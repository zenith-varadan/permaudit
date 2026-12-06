// F-03: Undeclared permission
// Uses browser.history.search() but manifest only declares 'cookies'.
browser.history.search({ text: "" });
browser.cookies.getAll({ domain: "example.com" });
