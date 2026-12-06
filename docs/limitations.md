# PermAudit Prototype — Known Limitations

**Version:** 0.1.0  
**Status:** Prototype — not production-ready

This document records the known limitations of the prototype analyzer, as required by PRD §10 and §12.

---

## Permission map coverage

The permission map (`data/api-permission-map.json`) covers only five API namespaces:

| Namespace | Permission asserted |
|---|---|
| `browser.history` / `chrome.history` | `history` |
| `browser.cookies` / `chrome.cookies` | `cookies` |
| `browser.bookmarks` / `chrome.bookmarks` | `bookmarks` |
| `browser.storage` / `chrome.storage` | none (usage recorded only) |
| `browser.tabs` / `chrome.tabs` | none (method-level rules not implemented) |

All other WebExtension API namespaces produce an `unmapped-api` finding. The map does **not** represent complete WebExtension API coverage.

---

## Scope analysis

- Only **top-level** `const`, `let`, and `var` declarations are resolved for aliases and destructuring. Function-scoped, block-scoped, and conditional declarations are not tracked.
- **Standalone destructured/alias references**: Destructured namespaces or aliases referenced without a member expression property access (e.g. passing as argument `doSomething(history)`) are not detected because the extractor inspects MemberExpression nodes.
- **Re-assignment** after the initial declaration is not detected. If a variable is reassigned, the pre-pass reflects only the initial declaration.
- **Alias chains** are not followed. An alias of an alias (e.g., `const c = b` where `b = browser`) is not resolved.
- **Cross-file** alias resolution is not implemented. Aliases defined in one file are not applied when analyzing other files.

---

## Dynamic access

- `browser[expr]` where `expr` is a non-literal identifier is recorded as an `unresolvedAccess`. The presence of an unresolved access promotes any affected permission finding to `uncertain`.
- Dynamic access is recognized only when the immediate object is a known browser root. Deeply nested dynamic access may not be recognized.

---

## Tabs permission

Individual `browser.tabs` method calls do not map to a permission assertion in this prototype. Some `tabs` API methods require the `tabs` permission (e.g., accessing `.url` on tab objects); others do not. Implementing correct method-level tabs rules is deferred.

---

## Storage permission

`browser.storage.*` usage is recorded. Whether the `storage` permission is required depends on the manifest version and context. This prototype records usage but does not assert a permission finding.

---

## Confidence levels

`medium` confidence (destructuring) means the prototype resolved a local name from an `ObjectPattern` declaration, but does not model potential shadowing of that name in nested scopes.

---

## What "potentially unused" means

The label `potentially-unused` means: no supporting API reference was detected in the **supplied fixture files** with the **supported detection patterns**. It does NOT mean the permission is definitely unnecessary. Reasons a real permission might not be detected include:

- The API is used via a pattern this prototype does not support (e.g., dynamic access, cross-file alias, `eval`-based code).
- The relevant source file was not included in the fixture's `files` list.
- A parse error prevented analysis of a file.

---

## What this prototype does not validate

- Real-world extension accuracy or production precision/recall.
- Host permission requirements.
- `content_scripts`, `background` service worker, or popup context distinctions.
- Obfuscated or minified code.
- Source-to-sink flows or security properties.
