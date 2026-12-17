/**
 * store-fetch.js
 * Parses public Firefox Add-ons (AMO) and Chrome Web Store URLs/IDs,
 * downloads public .xpi or .crx packages in memory with strict timeout & size caps,
 * and hands bytes directly to PermAudit's safe static unpacker.
 */

const FETCH_TIMEOUT_MS = 30_000;
const MAX_DOWNLOAD_BYTES = 50 * 1024 * 1024; // 50 MB compressed package cap

const CHROME_ID_RE = /^[a-p]{32}$/;

export function buildCwsCrxUrl(id) {
  return `https://clients2.google.com/service/update2/crx?response=redirect&prodversion=134.0&acceptformat=crx2,crx3&x=id%3D${encodeURIComponent(id)}%26installsource%3Dondemand%26uc`;
}

export function buildEdgeCrxUrl(id) {
  return `https://edge.microsoft.com/extensionwebstorebase/v1/crx?response=redirect&prod=chromiumcrx&prodchannel=&x=id%3D${encodeURIComponent(id)}%26installsource%3Dondemand%26uc`;
}

/**
 * Parse a store URL (Firefox AMO, Chrome Web Store, Microsoft Edge Add-ons, Opera Add-ons),
 * direct package URL, 32-char Chromium extension ID, or Firefox AMO slug/ID.
 * @param {string} rawInput
 * @returns {{
 *   store: 'amo'|'cws'|'edge'|'opera'|'url',
 *   id: string,
 *   isBareChromiumId?: boolean,
 *   apiUrl?: string,
 *   downloadUrl?: string,
 *   fallbackDownloadUrl?: string,
 *   storePageUrl?: string
 * }}
 */
export function parsePublicExtensionTarget(rawInput) {
  const input = String(rawInput || '').trim();
  if (!input) {
    throw new Error('Please enter a Firefox Add-ons URL, Chrome Web Store URL/ID, Edge Add-ons URL, or package URL.');
  }

  // 0. Explicit store prefixes: chrome:/cws:, edge:, amo:/firefox:, url:
  if (/^(?:chrome|cws):/i.test(input)) {
    const rest = input.replace(/^(?:chrome|cws):/i, '').trim();
    const idMatch = rest.match(/([a-p]{32})/i);
    if (!idMatch) {
      throw new Error('Expected a 32-character Chrome extension ID after prefix.');
    }
    const id = idMatch[1].toLowerCase();
    return {
      store: 'cws',
      id,
      downloadUrl: buildCwsCrxUrl(id),
      storePageUrl: `https://chromewebstore.google.com/detail/${id}`,
    };
  }
  if (/^edge:/i.test(input)) {
    const rest = input.replace(/^edge:/i, '').trim();
    const idMatch = rest.match(/([a-p]{32})/i);
    if (!idMatch) {
      throw new Error('Expected a 32-character Edge extension ID after edge: prefix.');
    }
    const id = idMatch[1].toLowerCase();
    return {
      store: 'edge',
      id,
      downloadUrl: buildEdgeCrxUrl(id),
      storePageUrl: `https://microsoftedge.microsoft.com/addons/detail/${id}`,
    };
  }
  if (/^url:/i.test(input)) {
    const directUrl = input.replace(/^url:/i, '').trim();
    return {
      store: 'url',
      id: directUrl.split('?')[0].split('/').pop() || 'extension.zip',
      downloadUrl: directUrl,
      storePageUrl: directUrl,
    };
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

  // 3. Microsoft Edge Add-ons URL
  const edgeMatch = input.match(/^https?:\/\/microsoftedge\.microsoft\.com\/addons\/detail\/(?:[^/]+\/)?([a-p]{32})(?:[/?#]|$)/i);
  if (edgeMatch) {
    const id = edgeMatch[1].toLowerCase();
    return {
      store: 'edge',
      id,
      downloadUrl: buildEdgeCrxUrl(id),
      storePageUrl: `https://microsoftedge.microsoft.com/addons/detail/${id}`,
    };
  }

  // 4. Chrome Web Store URL (chromewebstore.google.com or chrome.google.com/webstore)
  const cwsMatch = input.match(/^https?:\/\/(?:chromewebstore\.google\.com|chrome\.google\.com\/webstore)\/(?:[^?#]*\/)?detail\/(?:[^/]+\/)?([a-p]{32})(?:[/?#]|$)/i);
  if (cwsMatch) {
    const id = cwsMatch[1].toLowerCase();
    return {
      store: 'cws',
      id,
      downloadUrl: buildCwsCrxUrl(id),
      storePageUrl: `https://chromewebstore.google.com/detail/${id}`,
    };
  }

  // 5. Opera Add-ons URL
  const operaMatch = input.match(/^https?:\/\/addons\.opera\.com\/(?:[^/]+\/)?extensions\/details\/([^/?#]+)/i);
  if (operaMatch) {
    const slug = decodeURIComponent(operaMatch[1]);
    return {
      store: 'opera',
      id: slug,
      downloadUrl: `https://addons.opera.com/extensions/download/${encodeURIComponent(slug)}/`,
      storePageUrl: input,
    };
  }

  // 6. Bare 32-char Chromium Extension ID (Chrome/Brave or Edge)
  if (CHROME_ID_RE.test(input.toLowerCase())) {
    const id = input.toLowerCase();
    return {
      store: 'cws',
      id,
      isBareChromiumId: true,
      downloadUrl: buildCwsCrxUrl(id),
      fallbackDownloadUrl: buildEdgeCrxUrl(id),
      storePageUrl: `https://chromewebstore.google.com/detail/${id}`,
    };
  }

  // 7. Generic direct download URL (GitHub releases asset, custom CDN link, etc.)
  if (/^https?:\/\//i.test(input)) {
    const filePart = input.split('?')[0].split('/').pop() || 'extension.zip';
    return {
      store: 'url',
      id: filePart,
      downloadUrl: input,
      storePageUrl: input,
    };
  }

  // 8. Explicit Firefox prefix or bare AMO slug/ID (e.g. "amo:ublock-origin" or "uBlock0@raymondhill.net")
  const cleaned = input.replace(/^(?:amo|firefox):/i, '').trim();
  return {
    store: 'amo',
    id: cleaned,
    apiUrl: `https://addons.mozilla.org/api/v5/addons/addon/${encodeURIComponent(cleaned)}/`,
    storePageUrl: `https://addons.mozilla.org/firefox/addon/${encodeURIComponent(cleaned)}/`,
  };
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
    if (res.status === 204) {
      throw new Error('Store returned 204 No Content (extension ID may be delisted, MV2-removed, or unlisted).');
    }
    if (!res.ok) {
      throw new Error(`Store request failed (${res.status} ${res.statusText || 'HTTP error'}) for ${url}`);
    }
    if (acceptJson) {
      return await res.json();
    }
    const contentType = String(res.headers.get('content-type') || '').toLowerCase();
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
    const isArchiveMagic =
      (buf[0] === 0x50 && buf[1] === 0x4b) || // PK (ZIP/XPI)
      (buf[0] === 0x43 && buf[1] === 0x72 && buf[2] === 0x32 && buf[3] === 0x34); // Cr24 (CRX)
    if (!isArchiveMagic && contentType.includes('text/html')) {
      throw new Error('URL returned an HTML webpage instead of an .xpi / .crx / .zip extension package.');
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

  let usedStore = target.store;
  let buffer;
  try {
    buffer = await fetchWithCap(target.downloadUrl, fetchImpl, false);
  } catch (err) {
    if (target.isBareChromiumId && target.fallbackDownloadUrl) {
      try {
        buffer = await fetchWithCap(target.fallbackDownloadUrl, fetchImpl, false);
        usedStore = 'edge';
      } catch {
        throw err;
      }
    } else {
      throw err;
    }
  }

  const storeLabel =
    usedStore === 'cws'
      ? 'Chrome Web Store'
      : usedStore === 'edge'
        ? 'Microsoft Edge Add-ons'
        : usedStore === 'opera'
          ? 'Opera Add-ons'
          : 'Direct URL';

  return {
    buffer,
    filename: usedStore === 'cws' || usedStore === 'edge' ? `${target.id}.crx` : target.id,
    timing: { fetchMs: Math.round(performance.now() - fetchStart) },
    storeMeta: {
      store: storeLabel,
      id: target.id,
      name: target.id,
      version: null,
      storeUrl: usedStore === 'edge' ? `https://microsoftedge.microsoft.com/addons/detail/${target.id}` : target.storePageUrl,
      downloadUrl: usedStore === 'edge' ? target.fallbackDownloadUrl : target.downloadUrl,
    },
  };
}
