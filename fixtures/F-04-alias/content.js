// F-04: Namespace alias
// const b = browser; then use b.history.search(...)
var b = browser;
b.history.search({ text: "alias test" });
b.history.deleteAll();
