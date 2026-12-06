// F-07: Dynamic/unresolved access
// browser[namespace][method](...) — values cannot be resolved statically.
var namespace = "history";
var method = "search";
browser[namespace][method]({ text: "dynamic test" });
