import { chromium } from '@playwright/test';
import path from 'path';
import { fileURLToPath } from 'url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const popupPath = path.resolve(__dirname, '../extension/popup.html');
const popupUrl = `file://${popupPath.replace(/\\/g, '/')}`;

async function run() {
  console.log(`Testing popup UI at: ${popupUrl}`);
  const browser = await chromium.launch({ headless: true });
  const context = await browser.newContext({
    viewport: { width: 500, height: 700 }
  });
  const page = await context.newPage();

  // Listen for console logs & errors
  page.on('console', msg => console.log(`[Browser Console ${msg.type()}]: ${msg.text()}`));
  page.on('pageerror', err => console.error(`[Browser PageError]: ${err.message}`));

  await page.goto(popupUrl);

  // Check header & version badge
  const title = await page.textContent('.logo');
  const versionBadge = await page.textContent('.brand-badge');
  console.log(`Logo text: ${title.trim()} | Version: ${versionBadge.trim()}`);
  if (versionBadge.trim() !== 'v1.2.0') {
    throw new Error(`Expected version badge v1.2.0, got ${versionBadge.trim()}`);
  }

  // Check presets
  const presets = await page.$$('.preset-btn');
  console.log(`Presets rendered count: ${presets.length}`);
  if (presets.length !== 6) {
    throw new Error(`Expected 6 preset buttons, got ${presets.length}`);
  }

  // Take screenshot of initial state (F-11 exfil selected by default)
  const screenshotPath1 = path.resolve(__dirname, '../screenshot-popup-initial.png');
  await page.screenshot({ path: screenshotPath1, fullPage: false });
  console.log(`Saved screenshot 1: ${screenshotPath1}`);

  // Verify status banner on initial load
  const statusText = await page.textContent('#statusText');
  const statExfil = await page.textContent('#statExfil');
  console.log(`Initial Status: ${statusText.trim()} | Exfil count: ${statExfil.trim()}`);

  // Click Direct / Clean Preset (F-01)
  console.log('Clicking Direct preset...');
  await page.click('button[data-preset="direct"]');
  const directStatus = await page.textContent('#statusText');
  console.log(`Direct Preset Status: ${directStatus.trim()}`);

  // Click Unused Permissions Preset (F-03)
  console.log('Clicking Unused Permissions preset...');
  await page.click('button[data-preset="unused"]');
  const unusedStatus = await page.textContent('#statusText');
  console.log(`Unused Preset Status: ${unusedStatus.trim()}`);

  // Click Dynamic Property Preset (F-08)
  console.log('Clicking Dynamic Property preset...');
  await page.click('button[data-preset="dynamic"]');
  const dynamicStatus = await page.textContent('#statusText');
  console.log(`Dynamic Preset Status: ${dynamicStatus.trim()}`);

  // Take screenshot of direct / clean audit results
  const screenshotPath2 = path.resolve(__dirname, '../screenshot-popup-clean.png');
  await page.click('button[data-preset="direct"]');
  await page.screenshot({ path: screenshotPath2, fullPage: false });
  console.log(`Saved screenshot 2: ${screenshotPath2}`);

  // Test Local Folder / File Picker tab
  console.log('Switching to Local Folder tab...');
  await page.click('#tabBtnFolder');
  await page.waitForTimeout(350);

  // Verify results area is hidden before selecting any files
  const isResultsVisibleBefore = await page.isVisible('#resultsArea');
  console.log(`Results visible on fresh Local Folder tab: ${isResultsVisibleBefore} (expected: false)`);
  if (isResultsVisibleBefore) {
    throw new Error('Audit results should be hidden when switching to Local Folder tab before selecting files');
  }

  const screenshotFolderTab = path.resolve(__dirname, '../screenshot-popup-folder-tab.png');
  await page.screenshot({ path: screenshotFolderTab, fullPage: false });
  console.log(`Saved screenshot folder tab (clean empty state): ${screenshotFolderTab}`);

  // Test selecting real extension fixture files via #filesInput
  console.log('Testing file selection audit...');
  const fixtureManifest = path.resolve(__dirname, '../fixtures/F-01-direct/manifest.json');
  const fixtureContent = path.resolve(__dirname, '../fixtures/F-01-direct/content.js');
  await page.setInputFiles('#filesInput', [fixtureManifest, fixtureContent]);

  // Wait for audit result update
  await page.waitForTimeout(500);
  const folderStatusText = await page.textContent('#folderStatus');
  const fileAuditStatus = await page.textContent('#statusText');
  console.log(`Folder Status text: ${folderStatusText.trim()} | Result Status: ${fileAuditStatus.trim()}`);

  const screenshotFolderResult = path.resolve(__dirname, '../screenshot-popup-folder-result.png');
  await page.screenshot({ path: screenshotFolderResult, fullPage: false });
  console.log(`Saved screenshot folder result: ${screenshotFolderResult}`);

  // Test Public Store tab
  console.log('Switching to Public Store tab...');
  await page.click('#tabBtnStore');
  await page.waitForTimeout(350);
  const isResultsVisibleOnStore = await page.isVisible('#resultsArea');
  if (isResultsVisibleOnStore) {
    throw new Error('Expected #resultsArea to remain hidden when switching to fresh Public Store tab');
  }
  await page.click('[data-store-example*="ublock-origin"]');
  const populatedStoreUrl = await page.inputValue('#storeUrlInput');
  if (!populatedStoreUrl.includes('ublock-origin')) {
    throw new Error('Expected example pill to populate #storeUrlInput');
  }
  const screenshotStoreTab = path.resolve(__dirname, '../screenshot-popup-store-tab.png');
  await page.screenshot({ path: screenshotStoreTab, fullPage: false });
  console.log(`Saved screenshot store tab: ${screenshotStoreTab}`);

  // Test custom input audit via Custom Tab
  console.log('Switching to Custom Code tab...');
  await page.click('#tabBtnCustom');
  await page.waitForTimeout(350);
  const screenshotPath3 = path.resolve(__dirname, '../screenshot-popup-custom-tab.png');
  await page.screenshot({ path: screenshotPath3, fullPage: false });
  console.log(`Saved screenshot 3: ${screenshotPath3}`);

  console.log('Testing custom code input...');
  await page.fill('#manifestInput', '["history"]');
  await page.fill('#codeInput', 'chrome.history.search({text: ""});\neval(dynamicPayload);');
  await page.click('#btnRunAudit');

  const customStatus = await page.textContent('#statusText');
  const customApis = await page.textContent('#statApis');
  const riskScore = await page.textContent('#riskScoreNum');
  const injHtml = await page.innerHTML('#injectionArea');
  const hasExportPdf = await page.isVisible('#btnExportPdf');
  console.log(`Custom Audit Status: ${customStatus.trim()} | APIs: ${customApis.trim()} | Risk Score: ${riskScore.trim()} | PDF btn: ${hasExportPdf}`);
  if (!injHtml.includes('eval()')) {
    throw new Error('Expected toxic injection warning card for eval() in custom code tab');
  }
  if (!hasExportPdf) {
    throw new Error('Expected Export PDF button to be visible in results area');
  }

  const screenshotPath4 = path.resolve(__dirname, '../screenshot-popup-custom-result.png');
  await page.screenshot({ path: screenshotPath4, fullPage: false });
  console.log(`Saved screenshot 4: ${screenshotPath4}`);

  // Test Optimized Full Tab Mode
  console.log('Testing Full Tab Mode optimization...');
  await page.setViewportSize({ width: 1280, height: 800 });
  await page.click('#tabBtnPresets');
  await page.waitForTimeout(350);
  await page.click('button[data-preset="exfiltration"]');

  const openTabVisibleInFull = await page.isVisible('#btnOpenTab');
  if (openTabVisibleInFull) {
    throw new Error('Expected #btnOpenTab to be hidden in Full Tab mode');
  }

  const screenshotFullTab = path.resolve(__dirname, '../screenshot-full-tab.png');
  await page.screenshot({ path: screenshotFullTab, fullPage: false });
  console.log(`Saved screenshot full tab mode: ${screenshotFullTab}`);

  await page.click('#tabBtnFolder');
  await page.waitForTimeout(250);
  const openFolderTabVisibleInFull = await page.isVisible('#btnOpenFolderTab');
  if (openFolderTabVisibleInFull) {
    throw new Error('Expected #btnOpenFolderTab to be hidden in Full Tab mode');
  }
  console.log('Verified Full Tab hides all Open in Full Tab buttons.');

  // Test Full Tab Launch Animation (?launch=1)
  console.log('Testing Full Tab Launch Animation...');
  await page.goto(`${popupUrl}?launch=1`);
  await page.waitForTimeout(1500);
  const typedText = await page.textContent('#launchTypedText');
  console.log(`Launch typed text mid-animation: ${typedText}`);
  const screenshotLaunch = path.resolve(__dirname, '../screenshot-launch.png');
  await page.screenshot({ path: screenshotLaunch, fullPage: false });
  await page.waitForTimeout(1400);
  const overlayHidden = await page.evaluate(() => getComputedStyle(document.getElementById('launchOverlay')).display === 'none');
  if (!overlayHidden) {
    throw new Error('Expected launch overlay to settle and hide after launch animation');
  }

  await browser.close();
  console.log('Playwright UI tests completed successfully!');
}

run().catch(err => {
  console.error('Playwright UI test failed:', err);
  process.exit(1);
});
