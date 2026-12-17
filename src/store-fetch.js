/**
 * store-fetch.js
 * Parses public Firefox Add-ons (AMO) and Chrome Web Store URLs/IDs,
 * downloads public .xpi or .crx packages in memory with strict timeout & size caps,
 * and hands bytes directly to PermAudit's safe static unpacker.
 */

const FETCH_TIMEOUT_MS = 30_000;
const MAX_DOWNLOAD_BYTES = 50 * 1024 * 1024; // 50 MB compressed package cap

const CHROME_ID_RE = /^[a-p]{32}$/;

/**
 * Parse a store URL, direct package URL, Chrome extension ID, or Firefox AMO slug/ID.
 * @param {string} rawInput
 * @returns {{
 *   store: 'amo'|'cws'|'url',
 *   id: string,
 *   apiUrl?: string,
 *   downloadUrl?: string,
 *   storePageUrl?: string
 * }}
 */
export function parsePublicExtensionTarget(rawInput) {
  const input = String(rawInput || '').trim();
  if (!input) {
    throw new Error('Please enter a Firefox Add-ons URL, Chrome Web Store URL, or extension ID.');
  }

  // 1. Direct .xpi / .crx / .zip URL
  if (/^https?:\/\/.+\.(?:xpi|crx|zip)(?:\?.*)?$/i.test(input)) {
    const filePart = input.split('?')[0].split('/').pop() || 'extension.zip';
    return {
      store: 'url',
      id: filePart,
      downloadUrl: input,
      storePageUrl: input,
    };
  }

  // 2. Firefox Add-ons URL: https://addons.mozilla.org/.../addon/<slug>/
  const amoMatch = input.match(/^https?:\/\/addons\.mozilla\.org\/(?:[^/]+\/)?(?:firefox|android)\/addon\/([^/?#]+)/i);
  if (amoMatch) {
    const slug = decodeURIComponent(amoMatch[1]);
    return {
      store: 'amo',
      id: slug,
      apiUrl: `https://addons.mozilla.org/api/v5/addons/addon/${encodeURIComponent(slug)}/`,
      storePageUrl: `https://addons.mozilla.org/firefox/addon/${encodeURIComponent(slug)}/`,
    };
  }

  // 3. Chrome Web Store URL (chromewebstore.google.com or chrome.google.com/webstore)
  const cwsMatch = input.match(/^https?:\/\/(?:chromewebstore\.google\.com|chrome\.google\.com\/webstore)\/detail\/(?:[^/]+\/)?([a-p]{32})(?:[/?#]|$)/i);
  if (cwsMatch) {
    const id = cwsMatch[1].toLowerCase();
    return {
      store: 'cws',
      id,
      downloadUrl: buildCwsCrxUrl(id),
      storePageUrl: `https://chromewebstore.google.com/detail/${id}`,
    };
  }

  // 4. Bare 32-char Chrome Extension ID
  if (CHROME_ID_RE.test(input.toLowerCase())) {
    const id = input.toLowerCase();
    return {
      store: 'cws',
      id,
      downloadUrl: buildCwsCrxUrl(id),
      storePageUrl: `https://chromewebstore.google.com/detail/${id}`,
    };
  }

  // 5. Explicit prefix or Firefox Add-on ID/slug (e.g. "amo:ublock-origin" or "uBlock0@raymondhill.net")
  if (!/^https?:\/\//i.test(input)) {
    const cleaned = input.replace(/^amo:/i, '').trim();
    return {
      store: 'amo',
      id: cleaned,
      apiUrl: `https://addons.mozilla.org/api/v5/addons/addon/${encodeURIComponent(cleaned)}/`,
      storePageUrl: `https://addons.mozilla.org/firefox/addon/${encodeURIComponent(cleaned)}/`,
    };
  }

  throw new Error('Unrecognized extension URL. Use a Firefox Add-ons URL, Chrome Web Store URL/ID, or direct .xpi/.crx URL.');
}

export function buildCwsCrxUrl(id) {
  return `https://clients2.google.com/service/update2/crx?response=redirect&prodversion=134.0&acceptformat=crx2,crx3&x=id%3D${encodeURIComponent(id)}%26installsource%3Dondemand%26uc`;
}

async function fetchWithCap(url, fetchImpl = fetch, acceptJson = false) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), FETCH_TIMEOUT_MS);
  try {
    const res = await fetchImpl(url, {
      signal: controller.signal,
      redirect: 'follow',
      headers: {
        'User-Agent': 'PermAudit/1.2.0 (Static Extension Security Auditor)',
        Accept: acceptJson ? 'application/json' : '*/*',
      },
    });
    if (!res.ok) {
      throw new Error(`Store request failed (${res.status} ${res.statusText || 'HTTP error'}) for ${url}`);
    }
    if (acceptJson) {
      return await res.json();
    }
    const contentLen = Number(res.headers.get('content-length') || 0);
    if (contentLen > MAX_DOWNLOAD_BYTES) {
      throw new Error(`Public extension package exceeds 50 MB download limit (${Math.round(contentLen / (1024 * 1024))} MB).`);
    }
    const buf = new Uint8Array(await res.arrayBuffer());
    if (buf.byteLength === 0) {
      throw new Error('Store returned an empty package (0 bytes). Check that the extension ID is public and still listed.');
    }
    if (buf.byteLength > MAX_DOWNLOAD_BYTES) {
      throw new Error(`Public extension package exceeds 50 MB download limit.`);
    }
    return buf;
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Download a public extension (.xpi or .crx) into an in-memory Uint8Array.
 * @param {string} targetInput
 * @param {Function} [fetchImpl]
 */
export async function fetchPublicExtension(targetInput, fetchImpl = fetch) {
  const fetchStart = performance.now();
  const target = parsePublicExtensionTarget(targetInput);

  if (target.store === 'amo') {
    const meta = await fetchWithCap(target.apiUrl, fetchImpl, true);
    const fileUrl =
      meta?.current_version?.file?.url ||
      (Array.isArray(meta?.current_version?.files) ? meta.current_version.files[0]?.url : null);
    if (!fileUrl) {
      throw new Error(`Firefox Add-on '${target.id}' does not expose a downloadable current_version file URL.`);
    }
    const buffer = await fetchWithCap(fileUrl, fetchImpl, false);
    const nameObj = meta.name;
    const displayName =
      typeof nameObj === 'string'
        ? nameObj
        : nameObj?.['en-US'] || (nameObj ? Object.values(nameObj)[0] : target.id);

    return {
      buffer,
      filename: `${target.id}.xpi`,
      timing: { fetchMs: Math.round(performance.now() - fetchStart) },
      storeMeta: {
        store: 'Firefox Add-ons (AMO)',
        id: target.id,
        name: displayName || target.id,
        version: meta.current_version?.version || null,
        storeUrl: meta.url || target.storePageUrl,
        downloadUrl: fileUrl,
      },
    };
  }

  const buffer = await fetchWithCap(target.downloadUrl, fetchImpl, false);
  return {
    buffer,
    filename: target.store === 'cws' ? `${target.id}.crx` : target.id,
    timing: { fetchMs: Math.round(performance.now() - fetchStart) },
    storeMeta: {
      store: target.store === 'cws' ? 'Chrome Web Store' : 'Direct URL',
      id: target.id,
      name: target.id,
      version: null,
      storeUrl: target.storePageUrl,
      downloadUrl: target.downloadUrl,
    },
  };
}
