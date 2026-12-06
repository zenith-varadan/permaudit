// F-05: Object destructuring
// const { history } = browser; history.search(...)
var { history } = browser;
history.search({ text: "destructuring test" });
history.deleteAll();
