/**
 * extension/popup.js
 * Wires the browser extension UI to the in-browser PermAudit engine.
 */

document.addEventListener('DOMContentLoaded', () => {
  const manifestInput = document.getElementById('manifestInput');
  const codeInput = document.getElementById('codeInput');
  const btnRunAudit = document.getElementById('btnRunAudit');
  const btnOpenTab = document.getElementById('btnOpenTab');
  const presetsContainer = document.getElementById('presetsContainer');

  const resultsArea = document.getElementById('resultsArea');
  const statusBanner = document.getElementById('statusBanner');
  const statusText = document.getElementById('statusText');
  const statusTag = document.getElementById('statusTag');

  const statApis = document.getElementById('statApis');
  const statFindings = document.getElementById('statFindings');
  const statExfil = document.getElementById('statExfil');
  const statUnresolved = document.getElementById('statUnresolved');

  const exfilArea = document.getElementById('exfilArea');
  const findingsBody = document.getElementById('findingsBody');
  const evidenceBody = document.getElementById('evidenceBody');

  const tabBtnPresets = document.getElementById('tabBtnPresets');
  const tabBtnFolder = document.getElementById('tabBtnFolder');
  const tabBtnStore = document.getElementById('tabBtnStore');
  const tabBtnCustom = document.getElementById('tabBtnCustom');
  const panePresets = document.getElementById('panePresets');
  const paneFolder = document.getElementById('paneFolder');
  const paneStore = document.getElementById('paneStore');
  const paneCustom = document.getElementById('paneCustom');

  let currentTab = 'presets';
  let presetReport = null;
  let folderReport = null;
  let storeReport = null;
  let customReport = null;

  const tabSlider = document.getElementById('tabSlider');
  const TAB_ORDER = { presets: 0, folder: 1, store: 2, custom: 3 };

  function getTabButtonByName(tabName) {
    if (tabName === 'folder') return tabBtnFolder;
    if (tabName === 'store') return tabBtnStore;
    if (tabName === 'custom') return tabBtnCustom;
    return tabBtnPresets;
  }

  function positionTabSlider(activeBtn) {
    if (!tabSlider || !activeBtn) return;
    tabSlider.style.width = `${activeBtn.offsetWidth}px`;
    tabSlider.style.transform = `translateX(${activeBtn.offsetLeft}px)`;
  }

  function setActiveTab(activeBtn, activePane, tabName) {
    const prevIdx = TAB_ORDER[currentTab] ?? 0;
    const nextIdx = TAB_ORDER[tabName] ?? 0;
    const slideClass =
      nextIdx > prevIdx ? 'animate-slide-right' : nextIdx < prevIdx ? 'animate-slide-left' : 'animate-enter';

    currentTab = tabName;
    [tabBtnPresets, tabBtnFolder, tabBtnStore, tabBtnCustom].forEach(btn => {
      if (!btn) return;
      btn.classList.remove('active');
      btn.setAttribute('aria-selected', 'false');
    });
    [panePresets, paneFolder, paneStore, paneCustom].forEach(pane => {
      if (pane) pane.style.display = 'none';
    });
    if (activeBtn) {
      activeBtn.classList.add('active');
      activeBtn.setAttribute('aria-selected', 'true');
      positionTabSlider(activeBtn);
    }
    if (activePane) {
      activePane.style.display = 'block';
      activePane.classList.remove('animate-enter', 'animate-slide-right', 'animate-slide-left');
      void activePane.offsetWidth;
      activePane.classList.add(slideClass);
    }

    // Only show audit results that belong to the active tab
    if (tabName === 'presets') {
      if (presetReport) renderResults(presetReport);
      else resultsArea.style.display = 'none';
    } else if (tabName === 'folder') {
      if (folderReport) renderResults(folderReport);
      else resultsArea.style.display = 'none';
    } else if (tabName === 'store') {
      if (storeReport) renderResults(storeReport);
      else resultsArea.style.display = 'none';
    } else if (tabName === 'custom') {
      if (customReport) renderResults(customReport);
      else resultsArea.style.display = 'none';
    }
  }

  if (tabBtnPresets) {
    tabBtnPresets.addEventListener('click', () => setActiveTab(tabBtnPresets, panePresets, 'presets'));
  }
  if (tabBtnFolder) {
    tabBtnFolder.addEventListener('click', () => setActiveTab(tabBtnFolder, paneFolder, 'folder'));
  }
  if (tabBtnStore) {
    tabBtnStore.addEventListener('click', () => setActiveTab(tabBtnStore, paneStore, 'store'));
  }
  if (tabBtnCustom) {
    tabBtnCustom.addEventListener('click', () => setActiveTab(tabBtnCustom, paneCustom, 'custom'));
  }

  // Local Folder & File Picker
  const folderInput = document.getElementById('folderInput');
  const filesInput = document.getElementById('filesInput');
  const btnSelectFolder = document.getElementById('btnSelectFolder');
  const btnSelectFiles = document.getElementById('btnSelectFiles');
  const btnOpenFolderTab = document.getElementById('btnOpenFolderTab');
  const folderStatus = document.getElementById('folderStatus');

  function isPopupMode() {
    return window.innerWidth < 672 && location.protocol !== 'file:';
  }

  function openInFullTab(queryString = '?launch=1') {
    const base = location.href.split('?')[0];
    const url = `${base}${queryString}`;
    const closeIfPopup = () => {
      if (window.innerWidth < 672 && location.protocol !== 'file:') {
        window.close();
      }
    };
    const api = (typeof browser !== 'undefined' && browser.tabs && browser.tabs.create)
      ? browser
      : (typeof chrome !== 'undefined' && chrome.tabs && chrome.tabs.create ? chrome : null);

    if (api) {
      try {
        const res = api.tabs.create({ url });
        if (res && typeof res.then === 'function') {
          res.then(closeIfPopup).catch(closeIfPopup);
        } else {
          setTimeout(closeIfPopup, 40);
        }
        return;
      } catch {
        // Fallback below
      }
    }
    window.open(url, '_blank');
    setTimeout(closeIfPopup, 40);
  }

  if (btnSelectFolder && folderInput) {
    btnSelectFolder.addEventListener('click', () => {
      if (isPopupMode()) {
        openInFullTab('?tab=folder&launch=1&pick=folder');
        return;
      }
      folderInput.click();
    });
  }
  if (btnSelectFiles && filesInput) {
    btnSelectFiles.addEventListener('click', () => {
      if (isPopupMode()) {
        openInFullTab('?tab=folder&launch=1&pick=files');
        return;
      }
      filesInput.click();
    });
  }
  if (btnOpenFolderTab) {
    btnOpenFolderTab.addEventListener('click', () => {
      openInFullTab('?tab=folder&launch=1');
    });
  }

  const WORKER_TIMEOUT_MS = 60000;

  async function runAuditAsync(payload) {
    // Use Web Worker when running inside an extension page (moz-extension:// or chrome-extension://)
    if (typeof Worker !== 'undefined' && location.protocol !== 'file:') {
      try {
        return await new Promise((resolve, reject) => {
          const worker = new Worker('analyzer.worker.js');
          const id = Date.now() + Math.random();
          const timer = setTimeout(() => {
            worker.terminate();
            reject(new Error('Analysis timed out after 60 seconds.'));
          }, WORKER_TIMEOUT_MS);

          worker.onmessage = (event) => {
            if (!event.data || event.data.id !== id) return;
            clearTimeout(timer);
            worker.terminate();
            if (event.data.ok) {
              resolve(event.data.report);
            } else {
              reject(new Error(event.data.error || 'Worker analysis failed.'));
            }
          };

          worker.onerror = (err) => {
            clearTimeout(timer);
            worker.terminate();
            reject(new Error(err.message || 'Worker execution failed.'));
          };

          worker.postMessage({ id, ...payload });
        });
      } catch (workerErr) {
        console.warn('Worker fallback to main thread:', workerErr.message);
      }
    }

    // Fallback for file:// test environment or restricted worker contexts
    const start = performance.now();
    if (payload.type === 'audit-archive') {
      const unpacked = await window.PermAudit.unpackArchive(payload.buffer);
      const targetManifest = {
        ...unpacked.manifest,
        fixtureId: (payload.storeMeta && payload.storeMeta.name) || unpacked.manifest.name || payload.filename || 'archive.xpi',
      };
      const report = window.PermAudit.runPermAudit({
        manifest: targetManifest,
        files: unpacked.files,
        packageFormat: unpacked.stats && unpacked.stats.packageFormat ? unpacked.stats.packageFormat : null,
        storeMeta: payload.storeMeta || null,
      });
      return {
        ...report,
        analysisMs: Math.round(performance.now() - start),
        unpackStats: unpacked.stats,
      };
    }
    const report = window.PermAudit.runPermAudit({
      manifest: payload.manifest,
      files: payload.files,
    });
    return { ...report, analysisMs: Math.round(performance.now() - start) };
  }

  const folderErrorCard = document.getElementById('folderErrorCard');

  function setFolderError(message) {
    if (!folderErrorCard) return;
    if (!message) {
      folderErrorCard.style.display = 'none';
      folderErrorCard.textContent = '';
      return;
    }
    folderErrorCard.style.display = 'block';
    folderErrorCard.innerHTML = `<div class="risk-title">Could Not Audit Selection</div><div class="risk-detail">${escapeHtml(message)}</div>`;
  }

  function setFolderLoading(isLoading, statusMsg) {
    if (btnSelectFolder) btnSelectFolder.disabled = isLoading;
    if (btnSelectFiles) btnSelectFiles.disabled = isLoading;
    if (folderStatus && statusMsg !== undefined) folderStatus.textContent = statusMsg;
  }

  async function handleSelectedFiles(fileList) {
    const files = Array.from(fileList || []);
    if (files.length === 0) return;
    setFolderError(null);

    // Check if user dropped/selected an .xpi, .crx, or .zip archive
    const archiveFile = files.find(f => /\.(xpi|crx|zip)$/i.test(f.name));
    if (archiveFile) {
      setFolderLoading(true, `Unpacking ${archiveFile.name}...`);
      try {
        const buffer = await archiveFile.arrayBuffer();
        folderReport = await runAuditAsync({
          type: 'audit-archive',
          buffer,
          filename: archiveFile.name,
        });
        const permCount = (folderReport.declaredPermissions || []).length + (folderReport.hostPermissions || []).length;
        const jsCount = folderReport.unpackStats ? folderReport.unpackStats.extractedFiles : 0;
        setFolderLoading(false, `Scanned ${folderReport.fixtureId}: ${jsCount} file(s), ${permCount} permission(s) in ${folderReport.analysisMs || 0} ms.`);
        renderResults(folderReport);
      } catch (err) {
        setFolderLoading(false, 'Archive audit failed.');
        setFolderError(err.message);
      }
      return;
    }

    setFolderLoading(true, `Reading ${files.length} file(s)...`);

    // Normalize relative paths (strip top-level folder prefix from webkitdirectory uploads)
    function getRelPath(f) {
      const raw = (f.webkitRelativePath || f.name).replace(/\\/g, '/');
      if (f.webkitRelativePath && raw.includes('/')) {
        return raw.slice(raw.indexOf('/') + 1);
      }
      return raw;
    }

    // Locate root manifest.json
    const manifestFile = files.find(f => getRelPath(f).toLowerCase() === 'manifest.json') ||
                         files.find(f => f.name.toLowerCase() === 'manifest.json');
    let parsedManifest = { permissions: [] };
    let extName = 'Selected Extension';

    if (manifestFile) {
      try {
        const text = await manifestFile.text();
        const parsed = JSON.parse(text);
        parsedManifest = parsed;
        if (parsed.name) extName = parsed.name;
      } catch (err) {
        setFolderLoading(false, 'Invalid manifest.json.');
        setFolderError(`Failed to parse manifest.json: ${err.message}`);
        return;
      }
    }

    // Filter JS and HTML source files (ignore node_modules, .git, etc.)
    const sourceFiles = files.filter(f => {
      const path = getRelPath(f).toLowerCase();
      return /\.(js|mjs|html|htm)$/i.test(path) && !path.includes('node_modules') && !path.includes('.git');
    });

    if (sourceFiles.length === 0 && !manifestFile) {
      setFolderLoading(false, '');
      setFolderError('No manifest.json, .xpi/.zip package, or .js files were found in your selection.');
      return;
    }

    const filePayloads = [];
    let jsCount = 0;
    for (const srcFile of sourceFiles) {
      try {
        const rel = getRelPath(srcFile);
        const content = await srcFile.text();
        filePayloads.push({ name: rel, content });
        if (/\.(js|mjs)$/i.test(rel)) jsCount++;
      } catch (err) {
        console.error('Failed to read file:', srcFile.name, err);
      }
    }

    try {
      folderReport = await runAuditAsync({
        type: 'audit-files',
        manifest: parsedManifest,
        files: filePayloads.length > 0 ? filePayloads : [{ name: 'manifest.json', content: '' }],
      });
      const permCount = (parsedManifest.permissions || []).length + (parsedManifest.host_permissions || []).length;
      setFolderLoading(false, `Scanned ${extName}: ${jsCount} JS file(s), ${permCount} declared permission(s).`);
      renderResults(folderReport);
    } catch (err) {
      setFolderLoading(false, 'Audit failed.');
      setFolderError(err.message);
    }
  }

  if (folderInput) {
    folderInput.addEventListener('change', (e) => handleSelectedFiles(e.target.files));
  }
  if (filesInput) {
    filesInput.addEventListener('change', (e) => handleSelectedFiles(e.target.files));
  }

  // Drag-and-drop support on Drop Zone
  const dropZone = document.getElementById('dropZone');
  if (dropZone) {
    dropZone.addEventListener('dragover', (e) => {
      e.preventDefault();
      dropZone.style.borderColor = 'var(--primary)';
      dropZone.style.background = 'rgba(244, 244, 245, 0.08)';
    });
    dropZone.addEventListener('dragleave', () => {
      dropZone.style.borderColor = '';
      dropZone.style.background = '';
    });
    dropZone.addEventListener('drop', (e) => {
      e.preventDefault();
      dropZone.style.borderColor = '';
      dropZone.style.background = '';
      if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files.length > 0) {
        handleSelectedFiles(e.dataTransfer.files);
      }
    });
  }

  // Public Store Extension Analyzer
  const storeUrlInput = document.getElementById('storeUrlInput');
  const btnAuditStore = document.getElementById('btnAuditStore');
  const storeStatus = document.getElementById('storeStatus');
  const storeErrorCard = document.getElementById('storeErrorCard');
  const storeExamples = document.getElementById('storeExamples');

  if (storeExamples && storeUrlInput) {
    storeExamples.addEventListener('click', (e) => {
      const btn = e.target.closest('[data-store-example]');
      if (!btn) return;
      storeUrlInput.value = btn.dataset.storeExample || '';
      storeUrlInput.focus();
    });
  }

  function setStoreLoading(isLoading, msg) {
    if (btnAuditStore) btnAuditStore.disabled = isLoading;
    if (storeUrlInput) storeUrlInput.disabled = isLoading;
    if (storeStatus && msg !== undefined) storeStatus.textContent = msg;
  }

  function setStoreError(message, rawTarget, downloadUrl) {
    if (!storeErrorCard) return;
    storeErrorCard.textContent = '';
    if (!message) {
      storeErrorCard.style.display = 'none';
      return;
    }
    storeErrorCard.style.display = 'block';

    const titleEl = document.createElement('div');
    titleEl.className = 'risk-title';
    titleEl.textContent = 'Could Not Fetch Public Package in Browser';
    storeErrorCard.appendChild(titleEl);

    const detailEl = document.createElement('div');
    detailEl.className = 'risk-detail';
    detailEl.textContent = message;
    storeErrorCard.appendChild(detailEl);

    const hintEl = document.createElement('div');
    hintEl.className = 'risk-sub';
    const cmdText = `node src/cli.js --store "${rawTarget || ''}" --html --pdf`;
    const cliLine = document.createElement('div');
    cliLine.textContent = 'Tip: Run from PermAudit CLI or download the package and drop it in Local folder: ';
    const codeEl = document.createElement('code');
    codeEl.textContent = cmdText;
    cliLine.appendChild(codeEl);
    hintEl.appendChild(cliLine);

    if (downloadUrl && /^https?:\/\//i.test(downloadUrl)) {
      const linkWrap = document.createElement('div');
      linkWrap.style.marginTop = '6px';
      const link = document.createElement('a');
      link.href = downloadUrl;
      link.target = '_blank';
      link.rel = 'noopener noreferrer';
      link.style.color = 'var(--on-danger)';
      link.style.textDecoration = 'underline';
      link.textContent = 'Open store package download URL directly';
      linkWrap.appendChild(link);
      hintEl.appendChild(linkWrap);
    }

    storeErrorCard.appendChild(hintEl);
  }

  function getExtPermissionsApi() {
    if (typeof browser !== 'undefined' && browser.permissions && browser.permissions.request) return browser.permissions;
    if (typeof chrome !== 'undefined' && chrome.permissions && chrome.permissions.request) return chrome.permissions;
    return null;
  }

  function getRequiredOriginsForTarget(target) {
    if (target.store === 'amo') {
      return ['https://addons.mozilla.org/*'];
    }
    if (target.store === 'cws') {
      return target.isBareChromiumId
        ? ['https://clients2.google.com/*', 'https://clients2.googleusercontent.com/*', 'https://edge.microsoft.com/*', '*://*.dl.delivery.mp.microsoft.com/*']
        : ['https://clients2.google.com/*', 'https://clients2.googleusercontent.com/*'];
    }
    if (target.store === 'edge') {
      return ['https://edge.microsoft.com/*', '*://*.dl.delivery.mp.microsoft.com/*'];
    }
    if (target.store === 'opera') {
      return ['https://addons.opera.com/*', 'https://*/*'];
    }
    if (target.downloadUrl) {
      try {
        const u = new URL(target.downloadUrl);
        const origins = [`${u.origin}/*`];
        if (u.hostname === 'github.com' || u.hostname.endsWith('.github.com')) {
          origins.push('https://objects.githubusercontent.com/*', 'https://release-assets.githubusercontent.com/*');
        }
        return origins;
      } catch {
        return ['https://*/*'];
      }
    }
    return [];
  }

  async function ensureOptionalHostAccess(target, rawTarget) {
    const permsApi = getExtPermissionsApi();
    if (!permsApi || location.protocol === 'file:') return 'granted';

    const origins = getRequiredOriginsForTarget(target);
    if (origins.length === 0) return 'granted';

    try {
      const alreadyGranted = await permsApi.contains({ origins });
      if (alreadyGranted) return 'granted';
    } catch {
      // Proceed to request
    }

    // In Firefox/Chromium toolbar popup mode, opening a permission doorhanger closes the popup.
    // Hand off seamlessly to Full Tab mode so the user can approve and view the audit without losing context.
    if (isPopupMode()) {
      openInFullTab(`?tab=store&target=${encodeURIComponent(rawTarget)}&launch=1`);
      return 'opened-tab';
    }

    try {
      const granted = await permsApi.request({ origins });
      return granted === false ? 'denied' : 'granted';
    } catch {
      return 'granted';
    }
  }

  async function fetchPackageBytes(url) {
    const res = await fetch(url, { redirect: 'follow' });
    if (res.status === 204) {
      throw new Error('Store returned 204 No Content (extension ID may be delisted, MV2-removed, or unlisted).');
    }
    if (!res.ok) {
      throw new Error(`Package download returned HTTP ${res.status}.`);
    }
    const contentType = String(res.headers.get('content-type') || '').toLowerCase();
    const buf = await res.arrayBuffer();
    if (!buf || buf.byteLength === 0) {
      throw new Error('Store returned an empty 0-byte response.');
    }
    const bytes = new Uint8Array(buf);
    const isArchiveMagic =
      (bytes[0] === 0x50 && bytes[1] === 0x4b) ||
      (bytes[0] === 0x43 && bytes[1] === 0x72 && bytes[2] === 0x32 && bytes[3] === 0x34);
    if (!isArchiveMagic && contentType.includes('text/html')) {
      throw new Error('URL returned an HTML webpage instead of an .xpi / .crx / .zip extension package.');
    }
    return buf;
  }

  async function runStoreAudit() {
    if (!storeUrlInput) return;
    const rawTarget = storeUrlInput.value.trim();
    setStoreError(null);

    let target;
    try {
      target = window.PermAudit.parsePublicExtensionTarget(rawTarget);
    } catch (err) {
      setStoreLoading(false, 'Invalid store target.');
      setStoreError(err.message, rawTarget, null);
      return;
    }

    setStoreLoading(true, `Resolving ${target.store.toUpperCase()} target ${target.id}...`);

    const accessState = await ensureOptionalHostAccess(target, rawTarget);
    if (accessState === 'opened-tab') {
      setStoreLoading(false, 'Opened Full Tab so permission prompt stays open.');
      return;
    }
    if (accessState === 'denied') {
      setStoreLoading(false, 'Host permission declined.');
      setStoreError('Optional network access for this store domain was declined.', rawTarget, target.downloadUrl || target.storePageUrl);
      return;
    }

    let downloadUrl = target.downloadUrl;
    let storeName =
      target.store === 'cws' ? 'Chrome Web Store' :
      target.store === 'edge' ? 'Microsoft Edge Add-ons' :
      target.store === 'opera' ? 'Opera Add-ons' :
      target.store === 'amo' ? 'Firefox Add-ons (AMO)' : 'Direct URL';
    let storeMeta = {
      store: storeName,
      id: target.id,
      name: null,
      version: null,
      storeUrl: target.storePageUrl,
    };

    const fetchStart = performance.now();
    try {
      if (target.store === 'amo') {
        setStoreLoading(true, `Querying Firefox Add-ons metadata for '${target.id}'...`);
        const metaRes = await fetch(target.apiUrl, { headers: { Accept: 'application/json' } });
        if (!metaRes.ok) {
          throw new Error(`AMO metadata lookup returned HTTP ${metaRes.status}. Verify the add-on slug/URL is public.`);
        }
        const meta = await metaRes.json();
        const fileUrl =
          (meta.current_version && meta.current_version.file && meta.current_version.file.url) ||
          (meta.current_version && Array.isArray(meta.current_version.files) && meta.current_version.files[0] && meta.current_version.files[0].url);
        if (!fileUrl) {
          throw new Error(`No downloadable public .xpi file found for '${target.id}'.`);
        }
        downloadUrl = fileUrl;
        const nameObj = meta.name;
        const displayName = typeof nameObj === 'string'
          ? nameObj
          : (nameObj && (nameObj['en-US'] || Object.values(nameObj)[0])) || target.id;
        storeMeta = {
          store: 'Firefox Add-ons (AMO)',
          id: target.id,
          name: displayName,
          version: meta.current_version ? meta.current_version.version : null,
          storeUrl: meta.url || target.storePageUrl,
          downloadUrl: fileUrl,
        };
      }

      setStoreLoading(true, `Downloading package (${storeName})...`);
      let buffer;
      let resolvedStore = target.store;
      try {
        buffer = await fetchPackageBytes(downloadUrl);
      } catch (primaryErr) {
        if (target.isBareChromiumId && target.fallbackDownloadUrl) {
          try {
            setStoreLoading(true, `Checking Microsoft Edge Add-ons for ID ${target.id}...`);
            buffer = await fetchPackageBytes(target.fallbackDownloadUrl);
            resolvedStore = 'edge';
            storeMeta.store = 'Microsoft Edge Add-ons';
            storeMeta.storeUrl = `https://microsoftedge.microsoft.com/addons/detail/${target.id}`;
            downloadUrl = target.fallbackDownloadUrl;
          } catch {
            throw primaryErr;
          }
        } else {
          throw primaryErr;
        }
      }

      setStoreLoading(true, `Unpacking & analyzing ${storeMeta.name || target.id}...`);
      storeReport = await runAuditAsync({
        type: 'audit-archive',
        buffer,
        filename: (resolvedStore === 'cws' || resolvedStore === 'edge') ? `${target.id}.crx` : `${target.id}.xpi`,
        storeMeta,
      });

      const fetchMs = Math.round(performance.now() - fetchStart);
      const permCount = (storeReport.declaredPermissions || []).length + (storeReport.hostPermissions || []).length;
      const jsCount = storeReport.unpackStats ? storeReport.unpackStats.extractedFiles : storeReport.filesScanned || 0;
      const fmt = storeReport.packageFormat ? ` (.${storeReport.packageFormat})` : '';
      setStoreLoading(false, `Audited ${storeReport.fixtureId}${fmt}: ${jsCount} file(s), ${permCount} permission(s) — fetch ${fetchMs} ms, audit ${storeReport.analysisMs || 0} ms.`);
      renderResults(storeReport);
    } catch (err) {
      const msg = err && err.message ? err.message : String(err);
      const isCors = /networkerror|failed to fetch|cors|load failed/i.test(msg);
      const friendly = isCors
        ? `Browser blocked cross-origin download (${msg}). Check optional host permissions, download the package directly, or run the PermAudit CLI command below.`
        : msg;
      setStoreLoading(false, 'Public store audit could not complete in browser.');
      setStoreError(friendly, rawTarget, downloadUrl || target.storePageUrl);
    }
  }

  if (btnAuditStore) {
    btnAuditStore.addEventListener('click', runStoreAudit);
  }
  if (storeUrlInput) {
    storeUrlInput.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') runStoreAudit();
    });
  }

  // Full Tab Button
  btnOpenTab.addEventListener('click', () => {
    openInFullTab('?launch=1');
  });

  // Render Presets
  const presets = window.PermAudit.PRESETS;
  for (const [key, preset] of Object.entries(presets)) {
    const btn = document.createElement('button');
    btn.className = 'preset-btn';
    btn.dataset.preset = key;
    btn.innerHTML = `
      <span class="preset-name">${escapeHtml(preset.name)}</span>
      <span class="preset-desc">${escapeHtml(preset.description)}</span>
    `;
    btn.addEventListener('click', () => {
      document.querySelectorAll('.preset-btn').forEach(b => b.classList.remove('active'));
      btn.classList.add('active');
      manifestInput.value = JSON.stringify(preset.manifest.permissions || [], null, 2);
      codeInput.value = preset.files[0].content;
      executeAudit();
    });
    presetsContainer.appendChild(btn);
  }

  // Run Audit Button
  btnRunAudit.addEventListener('click', executeAudit);

  function executeAudit() {
    let permissions = [];
    try {
      const parsed = JSON.parse(manifestInput.value);
      permissions = Array.isArray(parsed) ? parsed : parsed.permissions || [];
    } catch {
      permissions = manifestInput.value
        .split(',')
        .map(s => s.trim().replace(/["'[\]]/g, ''))
        .filter(Boolean);
    }

    const code = codeInput.value;

    const report = window.PermAudit.runPermAudit({
      manifest: { permissions },
      files: [{ name: 'extension.js', content: code }],
    });

    if (currentTab === 'presets') {
      presetReport = report;
    } else {
      customReport = report;
    }

    renderResults(report);
  }

  let activeFindingFilter = 'all';
  let activeEvidenceFilter = 'risky';

  const HIGH_RISK_OR_SENSITIVE_PERMS = new Set([
    'cookies', 'history', 'webRequest', 'webRequestBlocking', 'proxy',
    'management', 'browsingData', 'privacy', 'nativeMessaging', 'debugger',
    'userScripts', 'bookmarks', 'topSites', 'identity',
  ]);

  const filterContainer = document.getElementById('findingFilters');
  if (filterContainer) {
    filterContainer.addEventListener('click', (e) => {
      const btn = e.target.closest('.filter-pill');
      if (!btn) return;
      activeFindingFilter = btn.dataset.filter || 'all';
      filterContainer.querySelectorAll('.filter-pill').forEach(p => {
        p.classList.remove('active');
        p.setAttribute('aria-pressed', 'false');
      });
      btn.classList.add('active');
      btn.setAttribute('aria-pressed', 'true');
      const current = getActiveReport();
      if (current) renderFindingsTable(current);
    });
  }

  const evidenceFilterContainer = document.getElementById('evidenceFilters');
  if (evidenceFilterContainer) {
    evidenceFilterContainer.addEventListener('click', (e) => {
      const btn = e.target.closest('.filter-pill');
      if (!btn) return;
      activeEvidenceFilter = btn.dataset.evFilter || 'risky';
      evidenceFilterContainer.querySelectorAll('.filter-pill').forEach(p => {
        p.classList.remove('active');
        p.setAttribute('aria-pressed', 'false');
      });
      btn.classList.add('active');
      btn.setAttribute('aria-pressed', 'true');
      const current = getActiveReport();
      if (current) renderEvidenceTable(current);
    });
  }

  function sortFindingsByThreat(findings = []) {
    const order = {
      'detected-usage-not-declared': 0,
      'potentially-unused': 1,
      uncertain: 2,
      'supported-by-detected-usage': 3,
      info: 4,
      'unmapped-api': 5,
    };
    return [...findings].sort((a, b) => (order[a.label] ?? 9) - (order[b.label] ?? 9));
  }

  function isRiskyApiCall(api, undeclaredSet) {
    if (!api) return false;
    if (api.requiredPermission && undeclaredSet.has(api.requiredPermission)) return true;
    if (api.requiredPermission && HIGH_RISK_OR_SENSITIVE_PERMS.has(api.requiredPermission)) return true;
    if (api.confidence && api.confidence !== 'high') return true;
    return false;
  }

  function renderFindingsTable(report) {
    const sorted = sortFindingsByThreat(report.findings || []);
    const filtered = activeFindingFilter === 'all'
      ? sorted
      : sorted.filter(f => f.label === activeFindingFilter);

    if (filtered.length === 0) {
      findingsBody.innerHTML = `<tr><td colspan="3" style="color: var(--text-muted); text-align: center;">No findings match filter '${escapeHtml(activeFindingFilter)}'.</td></tr>`;
      return;
    }

    findingsBody.innerHTML = filtered
      .map(f => {
        let badgeClass = 'badge-success';
        let badgeText = 'Supported';
        if (f.label === 'potentially-unused') {
          badgeClass = 'badge-warning';
          badgeText = 'Unused';
        }
        if (f.label === 'detected-usage-not-declared') {
          badgeClass = 'badge-danger';
          badgeText = 'Undeclared';
        }
        if (f.label === 'uncertain') {
          badgeClass = 'badge-warning';
          badgeText = 'Uncertain';
        }
        if (f.label === 'unmapped-api') {
          badgeClass = 'badge-info';
          badgeText = 'Unmapped';
        }
        if (f.label === 'info') {
          badgeClass = 'badge-info';
          badgeText = 'Info';
        }

        const evidenceFiles = (f.evidence || [])
          .map(e => `${e.file ? e.file + ' ' : ''}L${e.line}`)
          .filter(Boolean);
        const evidenceNote = evidenceFiles.length > 0
          ? `<div style="margin-top: 3px; font-size: 10px; color: var(--text-muted); font-family: var(--mono);">${evidenceFiles.length} call(s): ${evidenceFiles.slice(0, 3).join(', ')}${evidenceFiles.length > 3 ? '...' : ''}</div>`
          : '';

        return `
          <tr>
            <td><code>${escapeHtml(f.permission ?? 'n/a')}</code></td>
            <td><span class="badge ${badgeClass}" title="${escapeHtml(f.label)}">${escapeHtml(badgeText)}</span></td>
            <td>${escapeHtml(f.description)}${evidenceNote}</td>
          </tr>
        `;
      })
      .join('');
  }

  function renderHostAccess(report) {
    const hostBody = document.getElementById('hostAccessBody');
    if (!hostBody) return;
    const hostPerms = report.hostPermissions || [];
    const hostFindings = report.hostFindings || [];
    const observed = report.observedOrigins || [];

    if (hostPerms.length === 0 && observed.length === 0 && hostFindings.length === 0) {
      hostBody.innerHTML = `<tr><td colspan="3" style="color: var(--text-muted); text-align: center;">No host permissions or external URLs detected.</td></tr>`;
      return;
    }

    const rows = [];
    for (const host of hostPerms) {
      const finding = hostFindings.find(f => f.declared === host && (f.type === 'broad-host' || f.type === 'wildcard-domain'));
      if (finding && finding.canNarrow) {
        rows.push(`
          <tr>
            <td><code>${escapeHtml(host)}</code></td>
            <td><span class="badge badge-warning">Broad</span></td>
            <td>Suggest narrowing to: ${finding.suggested.map(s => `<code>${escapeHtml(s)}</code>`).join(', ')}</td>
          </tr>
        `);
      } else if (finding) {
        rows.push(`
          <tr>
            <td><code>${escapeHtml(host)}</code></td>
            <td><span class="badge badge-info">Broad</span></td>
            <td>${escapeHtml(finding.description)}</td>
          </tr>
        `);
      } else {
        rows.push(`
          <tr>
            <td><code>${escapeHtml(host)}</code></td>
            <td><span class="badge badge-success">Scoped</span></td>
            <td>Declared host pattern (${observed.length} observed origin(s) in code).</td>
          </tr>
        `);
      }
    }

    for (const sf of hostFindings.filter(f => f.type !== 'broad-host' && f.type !== 'wildcard-domain')) {
      rows.push(`
        <tr>
          <td><code>${escapeHtml(sf.declared)}</code></td>
          <td><span class="badge badge-warning">${escapeHtml(sf.type.replace('broad-', ''))}</span></td>
          <td>${escapeHtml(sf.description)}</td>
        </tr>
      `);
    }

    if (hostPerms.length === 0 && observed.length > 0) {
      rows.push(`
        <tr>
          <td><span style="color: var(--text-muted);">None declared</span></td>
          <td><span class="badge badge-info">Observed</span></td>
          <td>Outbound URLs: ${observed.map(s => `<code>${escapeHtml(s)}</code>`).join(', ')}</td>
        </tr>
      `);
    }

    hostBody.innerHTML = rows.join('');
  }

  function renderSecurityProfile(report) {
    const card = document.getElementById('securityProfileCard');
    const pill = document.getElementById('riskScorePill');
    const numEl = document.getElementById('riskScoreNum');
    const meterFill = document.getElementById('riskMeterFill');
    const gradeEl = document.getElementById('riskGradeBadge');
    const summaryEl = document.getElementById('riskProfileSummary');
    const catGrid = document.getElementById('riskCatGrid');
    const p = report.securityProfile;
    if (!card || !p) {
      if (card) card.style.display = 'none';
      return;
    }

    card.style.display = 'flex';
    const score = p.score ?? 0;
    const accent = score >= 75 ? 'var(--danger)' : score >= 50 ? '#fb923c' : score >= 25 ? 'var(--warning)' : 'var(--success)';
    if (pill) pill.style.borderColor = accent;
    if (numEl) {
      numEl.textContent = String(score);
      numEl.style.color = accent;
    }
    if (meterFill) {
      meterFill.style.width = `${score}%`;
      meterFill.style.background = accent;
    }
    if (gradeEl) {
      gradeEl.textContent = p.riskLabel;
      gradeEl.className = `badge ${score >= 75 ? 'badge-danger' : score >= 25 ? 'badge-warning' : 'badge-success'}`;
    }
    if (summaryEl) summaryEl.textContent = p.summary || '';

    if (catGrid && p.categories) {
      const items = [
        { label: 'Permissions', d: p.categories.permissions },
        { label: 'Host Scope', d: p.categories.hostAccess },
        { label: 'Data Leak', d: p.categories.exfiltration },
        { label: 'Injection', d: p.categories.injection },
      ];
      catGrid.innerHTML = items.map(it => {
        const st = it.d?.status || 'clean';
        const col =
          st === 'critical' || st === 'high' ? 'var(--danger)' :
          st === 'moderate' || st === 'low' ? 'var(--warning)' :
          'var(--success)';
        return `
          <div class="risk-chip">
            <span class="risk-chip-name">${escapeHtml(it.label)}</span>
            <span class="risk-chip-val" style="color:${col};">${escapeHtml(it.d?.tag || 'Clean')}</span>
          </div>`;
      }).join('');
    }

    const threatArea = document.getElementById('threatPriorityArea');
    if (threatArea) {
      const threats = p.prioritizedThreats || [];
      if (threats.length === 0) {
        threatArea.innerHTML = '';
      } else {
        const levelLabel = { critical: 'Critical', 'mid-critical': 'Mid-Critical', risky: 'Risky' };
        threatArea.innerHTML = threats.slice(0, 6).map(t => {
          const lvl = t.level || 'risky';
          const cls = lvl === 'critical' ? 'threat-lvl-critical' : lvl === 'mid-critical' ? 'threat-lvl-mid-critical' : 'threat-lvl-risky';
          return `
            <div class="threat-row" title="${escapeHtml(t.detail || t.title)}">
              <span class="threat-lvl ${cls}">${escapeHtml(levelLabel[lvl] || 'Risky')}</span>
              <span class="threat-title">${escapeHtml(t.title)}</span>
            </div>`;
        }).join('');
      }
    }
  }

  function renderEvidenceTable(report) {
    const allApis = report.detectedApis || [];
    const undeclaredSet = new Set(
      (report.findings || []).filter(f => f.label === 'detected-usage-not-declared').map(f => f.permission)
    );
    const riskyApis = allApis.filter(a => isRiskyApiCall(a, undeclaredSet));
    const omittedCount = Math.max(0, allApis.length - riskyApis.length);
    const rowsToShow = activeEvidenceFilter === 'all' ? allApis : riskyApis;

    const metaEl = document.getElementById('evidenceMeta');
    if (metaEl) {
      metaEl.textContent = activeEvidenceFilter === 'risky' && omittedCount > 0
        ? `(${riskyApis.length} shown, ${omittedCount} normal hidden)`
        : `(${allApis.length} total)`;
    }

    if (allApis.length === 0) {
      evidenceBody.innerHTML = `<tr><td colspan="4" style="color: var(--text-muted); text-align: center;">No WebExtension APIs called in code.</td></tr>`;
      return;
    }

    if (rowsToShow.length === 0) {
      evidenceBody.innerHTML = `<tr><td colspan="4" style="color: var(--text-muted); text-align: center;">No risky or sensitive API threats found (${omittedCount} routine API calls hidden). Click "All APIs" to inspect.</td></tr>`;
      return;
    }

    evidenceBody.innerHTML = rowsToShow
      .map(
        a => `
        <tr>
          <td><span style="color: var(--text-muted); font-family: var(--mono); font-size: 10px;">${a.file ? escapeHtml(a.file) + ' ' : ''}</span>Line ${a.line}, Col ${a.column}</td>
          <td>
            <code>${escapeHtml(a.apiPath)}</code>
            ${a.snippet ? `<div class="snippet-line">${escapeHtml(a.snippet)}</div>` : ''}
          </td>
          <td><span style="background: rgba(255,255,255,0.06); padding: 0.1rem 0.35rem; border-radius: 3px;">${escapeHtml(a.detectionMethod)}</span></td>
          <td style="color: ${a.confidence === 'high' ? 'var(--success)' : 'var(--warning)'}; font-weight: 600;">${escapeHtml(a.confidence)}</td>
        </tr>
      `
      )
      .join('');
  }

  function renderResults(report) {
    resultsArea.style.display = 'block';
    activeFindingFilter = 'all';
    activeEvidenceFilter = 'risky';
    if (filterContainer) {
      filterContainer.querySelectorAll('.filter-pill').forEach(p => {
        p.classList.toggle('active', p.dataset.filter === 'all');
      });
    }
    if (evidenceFilterContainer) {
      evidenceFilterContainer.querySelectorAll('.filter-pill').forEach(p => {
        p.classList.toggle('active', p.dataset.evFilter === 'risky');
      });
    }

    const highExfilRisks = (report.exfiltrationRisks || []).filter(r => r.severity !== 'medium');
    const allInjectionRisks = report.injectionRisks || [];
    const injectionRisks = allInjectionRisks.filter(r => r.severity === 'critical' || r.severity === 'high');
    const hasExfil = highExfilRisks.length > 0;
    const hasCritInj = injectionRisks.some(r => r.severity === 'critical');
    const hasInj = injectionRisks.length > 0;
    const hasUnused = report.findings.some(f => f.label === 'potentially-unused');
    const hasUndeclared = report.findings.some(f => f.label === 'detected-usage-not-declared');
    const hasUnresolved = (report.unresolvedAccesses?.length || 0) > 0;
    const hasParseErrors = (report.parseErrors?.length || 0) > 0;

    // Status Banner driven by threat priority (Critical -> Mid-Critical -> Risky -> Safe)
    statusBanner.className = 'status-banner';
    const profileScore = report.securityProfile?.score ?? 0;
    if (profileScore >= 75 || hasCritInj || highExfilRisks.some(r => r.scope === 'cross-file')) {
      statusBanner.classList.add('status-danger');
      statusText.textContent = hasExfil ? 'Critical: Potential Data Exfiltration Detected' : 'Critical: Toxic Code Injection Risk Detected';
      statusTag.className = 'badge badge-danger';
      statusTag.textContent = 'Critical';
    } else if (profileScore >= 50 || hasExfil || (hasUndeclared && report.securityProfile?.prioritizedThreats?.some(t => t.level === 'mid-critical'))) {
      statusBanner.classList.add('status-danger');
      statusText.textContent = hasExfil ? 'Mid-Critical: Sensitive Data Exfiltration Channel' : 'Mid-Critical: High-Risk Undeclared Permission';
      statusTag.className = 'badge badge-danger';
      statusTag.textContent = 'Mid-Critical';
    } else if (hasUndeclared || hasInj || profileScore >= 25) {
      statusBanner.classList.add('status-warning');
      statusText.textContent = hasUndeclared ? 'Risky: Undeclared Permission Usage' : hasInj ? 'Risky: Dynamic DOM / Timer Sink Detected' : 'Risky: Broad Host Access Scope';
      statusTag.className = 'badge badge-warning';
      statusTag.textContent = 'Risky';
    } else if (hasUnresolved || hasParseErrors) {
      statusBanner.classList.add('status-warning');
      statusText.textContent = 'Notice: Dynamic or Incomplete Code Analysis';
      statusTag.className = 'badge badge-warning';
      statusTag.textContent = 'Uncertain';
    } else if (hasUnused) {
      statusBanner.classList.add('status-safe');
      statusText.textContent = 'Safe (Minor Cleanup: Unused Declared Permission)';
      statusTag.className = 'badge badge-success';
      statusTag.textContent = 'Safe';
    } else {
      statusBanner.classList.add('status-safe');
      statusText.textContent = 'Safe: No Security Threats Detected';
      statusTag.className = 'badge badge-success';
      statusTag.textContent = 'Safe';
    }

    renderSecurityProfile(report);

    // Stats (preserve exact element IDs)
    const activeThreatCount = (report.securityProfile?.prioritizedThreats || []).length;
    statApis.textContent = report.detectedApis.length;
    statFindings.textContent = activeThreatCount;
    statExfil.textContent = highExfilRisks.length;
    statUnresolved.textContent = report.unresolvedAccesses.length;

    // Real Data Exfiltration Cards (exclude benign routine storage+fetch advisories)
    if (hasExfil) {
      exfilArea.innerHTML = highExfilRisks
        .map(
          r => `
        <div class="risk-alert-card">
          <div class="risk-title">${r.scope === 'cross-file' ? 'Cross-File Data Exfiltration Risk' : 'Potential Data Exfiltration Risk'}</div>
          <div class="risk-detail">${escapeHtml(r.description)}</div>
          <div class="risk-sub">
            Sensitive Read: <code>${escapeHtml((r.sources || []).join(', '))}</code> (${r.sourceFile ? escapeHtml(r.sourceFile) + ' ' : ''}Line ${r.lines?.source ?? 1})<br>
            Network Sink: <code>${escapeHtml((r.sinks || []).join(', '))}</code> (${r.sinkFile ? escapeHtml(r.sinkFile) + ' ' : ''}Line ${r.lines?.sink ?? 1})
          </div>
        </div>
      `
        )
        .join('');
    } else {
      exfilArea.innerHTML = '';
    }

    // Toxic Injection Card(s) — prioritize critical before high
    const sortedInjections = [...injectionRisks].sort((a, b) => (a.severity === 'critical' ? 0 : 1) - (b.severity === 'critical' ? 0 : 1));
    const injectionArea = document.getElementById('injectionArea');
    if (injectionArea) {
      if (hasInj) {
        injectionArea.innerHTML = sortedInjections
          .map(
            inj => `
          <div class="injection-alert-card ${inj.severity === 'critical' ? 'is-critical' : ''}">
            <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;margin-bottom:4px;">
              <strong style="font-size:12.5px;">Toxic Injection Risk: <code>${escapeHtml(inj.sink)}</code> (${escapeHtml(inj.file)} L${inj.line})</strong>
              <span class="badge ${inj.severity === 'critical' || inj.severity === 'high' ? 'badge-danger' : 'badge-warning'}">${escapeHtml(inj.severity)}</span>
            </div>
            <div style="font-size:12px;color:var(--text-muted);">${escapeHtml(inj.description)}</div>
            ${inj.remediation ? `<div style="font-size:11px;color:var(--text);margin-top:4px;">Fix: ${escapeHtml(inj.remediation)}</div>` : ''}
          </div>
        `
          )
          .join('');
      } else {
        injectionArea.innerHTML = '';
      }
    }

    // Findings, Host Access, & Threat-Filtered Evidence
    renderFindingsTable(report);
    renderHostAccess(report);
    renderEvidenceTable(report);

    // Parse errors & unresolved dynamic accesses diagnostics
    const diagSection = document.getElementById('diagnosticsSection');
    const diagBody = document.getElementById('diagnosticsBody');
    if (diagSection && diagBody) {
      const diags = [
        ...(report.parseErrors || []).map(e => ({
          loc: `${e.file || 'unknown'}${e.line ? ':' + e.line : ''}`,
          type: 'Parse Error',
          badge: 'badge-danger',
          detail: e.message || 'Syntax error prevented parsing.',
        })),
        ...(report.unresolvedAccesses || []).map(u => ({
          loc: `${u.file || 'unknown'}:${u.line}`,
          type: 'Dynamic Access',
          badge: 'badge-warning',
          detail: `${u.pattern || 'browser[expr]'} — ${u.description || 'Cannot resolve statically.'}`,
        })),
      ];
      if (diags.length > 0) {
        diagSection.style.display = 'block';
        diagBody.innerHTML = diags.map(d => `
          <tr>
            <td><code>${escapeHtml(d.loc)}</code></td>
            <td><span class="badge ${d.badge}">${escapeHtml(d.type)}</span></td>
            <td>${escapeHtml(d.detail)}</td>
          </tr>
        `).join('');
      } else {
        diagSection.style.display = 'none';
        diagBody.innerHTML = '';
      }
    }

    // Analysis Footer
    const footer = document.getElementById('analysisFooter');
    if (footer) {
      footer.style.display = 'flex';
      const filesCount = report.filesScanned !== undefined ? report.filesScanned : (report.detectedApis.length > 0 ? '1+' : '0');
      const entryCount = (report.entryPoints || []).length;
      const errCount = (report.parseErrors || []).length;
      const msText = report.analysisMs !== undefined ? `${report.analysisMs} ms` : 'instant';
      footer.innerHTML = `
        <span>Files: ${filesCount} | Entry points: ${entryCount} | Parse errors: ${errCount}</span>
        <span>Analysis time: ${escapeHtml(msText)}</span>
      `;
    }
  }

  function escapeHtml(str) {
    if (!str) return '';
    return String(str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#039;');
  }

  function getActiveReport() {
    if (currentTab === 'folder') return folderReport;
    if (currentTab === 'store') return storeReport;
    if (currentTab === 'custom') return customReport;
    return presetReport;
  }

  function downloadBlob(content, filename, mimeType) {
    const blob = new Blob([content], { type: mimeType });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  }

  document.getElementById('btnExportJson')?.addEventListener('click', () => {
    const report = getActiveReport();
    if (!report) return;
    downloadBlob(JSON.stringify(report, null, 2), 'permaudit-report.json', 'application/json');
  });

  document.getElementById('btnExportHtml')?.addEventListener('click', () => {
    const report = getActiveReport();
    if (!report || !window.PermAuditReports) return;
    const html = window.PermAuditReports.generateHtml(report);
    downloadBlob(html, 'permaudit-report.html', 'text/html');
  });

  document.getElementById('btnExportPdf')?.addEventListener('click', () => {
    const report = getActiveReport();
    if (!report || !window.PermAuditReports) return;
    const pdfBytes = window.PermAuditReports.generatePdf(report);
    downloadBlob(pdfBytes, 'permaudit-report.pdf', 'application/pdf');
  });

  function runFullTabLaunchAnimation() {
    const overlay = document.getElementById('launchOverlay');
    const typedEl = document.getElementById('launchTypedText');
    const subEl = document.getElementById('launchSub');
    const topNav = document.querySelector('.top-nav-shell');
    const appShell = document.querySelector('.app-shell');
    if (!overlay || !typedEl) return;

    let finished = false;
    const timers = [];
    const word = 'PermAudit';

    function revealExtension() {
      document.body.classList.remove('is-launching');
      if (topNav) topNav.classList.add('liquid-glass-enter');
      if (appShell) appShell.classList.add('liquid-glass-enter');
      const activeBtn = getTabButtonByName(currentTab);
      requestAnimationFrame(() => positionTabSlider(activeBtn));
    }

    function finishLaunch() {
      if (finished) return;
      finished = true;
      timers.forEach(clearTimeout);
      overlay.classList.remove('is-active', 'is-zooming', 'is-fading');
      overlay.style.display = 'none';
      revealExtension();
    }

    document.body.classList.add('is-launching');
    overlay.style.display = 'flex';
    overlay.classList.add('is-active');
    typedEl.textContent = '';

    overlay.addEventListener('click', finishLaunch, { once: true });
    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape') finishLaunch();
    }, { once: true });

    // Stage 1: Initial cursor beat (260ms) + clear typing of "PermAudit" (120ms/char)
    const startDelay = 260;
    const charDelay = 120;
    for (let i = 1; i <= word.length; i++) {
      timers.push(setTimeout(() => {
        typedEl.textContent = word.slice(0, i);
        if (i === 4 && subEl) subEl.classList.add('is-visible');
      }, startDelay + i * charDelay));
    }

    // Stage 2: Hold full title for 520ms, then zoom in middle (650ms)
    const zoomStartMs = startDelay + word.length * charDelay + 520;
    timers.push(setTimeout(() => {
      overlay.classList.add('is-zooming');
      overlay.classList.add('is-fading');
    }, zoomStartMs));

    // Stage 3: After zoom completes, hide overlay and run liquid-glass move & stop (900ms)
    timers.push(setTimeout(() => {
      finishLaunch();
    }, zoomStartMs + 660));
  }

  // Check URL params to restore tab if opened in a tab
  const urlParams = new URLSearchParams(window.location.search);
  const requestedTab = urlParams.get('tab');
  const requestedPick = urlParams.get('pick');
  const shouldLaunchAnim = urlParams.get('launch') === '1' || window.innerWidth >= 672;

  if (requestedTab === 'folder') {
    setActiveTab(tabBtnFolder, paneFolder, 'folder');
    if (requestedPick === 'files' && folderStatus) {
      folderStatus.textContent = 'Full Tab ready — click "Select .xpi / .crx / Files" or drop your package here.';
    } else if (requestedPick === 'folder' && folderStatus) {
      folderStatus.textContent = 'Full Tab ready — click "Select Folder" or drop your extension folder here.';
    }
  } else if (requestedTab === 'store') {
    setActiveTab(tabBtnStore, paneStore, 'store');
    const requestedTarget = urlParams.get('target');
    if (requestedTarget && storeUrlInput) {
      storeUrlInput.value = requestedTarget;
      setStoreLoading(false, 'Full Tab ready — click "Fetch & Audit Public Package" to approve access and analyze.');
    }
  } else if (requestedTab === 'custom') {
    setActiveTab(tabBtnCustom, paneCustom, 'custom');
  } else {
    positionTabSlider(tabBtnPresets);
    // Pre-select exfiltration preset on load for presets tab
    const firstPresetBtn = presetsContainer.querySelector('.preset-btn');
    if (firstPresetBtn) {
      firstPresetBtn.click();
    }
  }

  if (shouldLaunchAnim) {
    runFullTabLaunchAnimation();
  }

  window.addEventListener('resize', () => {
    positionTabSlider(getTabButtonByName(currentTab));
  });
});
