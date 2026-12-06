// F-09: Unknown API — not in permission map
// browser.notifications.create() is not in the prototype map.
browser.notifications.create("id1", { type: "basic", title: "Hello", message: "World" });
browser.alarms.create("myAlarm", { delayInMinutes: 1 });
