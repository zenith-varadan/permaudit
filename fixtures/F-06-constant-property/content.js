// F-06: Constant computed property
// browser["history"].search(...)
browser["history"].search({ text: "constant property test" });
browser["history"]["deleteUrl"]({ url: "https://example.com" });
