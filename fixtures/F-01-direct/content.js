// F-01: Direct API use
// Demonstrates browser.history.search() — direct member access pattern.
var query = { text: "example", maxResults: 5 };
browser.history.search(query);
browser.history.deleteUrl({ url: "https://example.com" });
