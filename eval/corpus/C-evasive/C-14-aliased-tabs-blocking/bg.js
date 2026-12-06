const b = browser;
b.tabs.query({ url: '*://example.com/*' });
b.webRequest.onBeforeRequest.addListener(() => {}, { urls: ['<all_urls>'] }, ['blocking']);