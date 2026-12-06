# PermAudit — Environments & Access Specification
**Document ID:** DOC-11-ENVIRONMENTS-AND-ACCESS  
**Project:** PermAudit (Firefox Extension Permission & Security Auditor)  
**Author:** Varadan  
**Date:** November 2026  
**Status:** Approved / Canonical (Phase 4 — Submission & Seminar)

---

## 1. Environments Overview

PermAudit is designed to operate in three distinct environments:

| Environment | Purpose | Target Platform | Dependencies |
|---|---|---|---|
| **Local Development** | Code authoring, debugging, and unit testing | Node.js $\ge 20.0.0$, Windows / macOS / Linux | `npm`, `acorn`, `acorn-walk`, `jszip`, `playwright` |
| **Browser Runtime** | Interactive extension execution and user audits | Firefox Developer Edition ($\ge 109.0$) | Zero native binaries; 100% pure client-side JavaScript |
| **CI / Automated Test** | Automated regression checks, linting, determinism | GitHub Actions / Headless Linux runner | `node:test`, `web-ext lint` |

---

## 2. Tooling & Dependencies Matrix

All dependencies utilized across PermAudit are free, open-source, and verified for supply-chain safety:

| Package | Version | License | Runtime / Build | Justification |
|---|---|:---:|:---:|---|
| `acorn` | `^8.14.1` | MIT | Both | Core AST parsing engine for ECMAScript syntax. |
| `acorn-walk` | `^8.3.4` | MIT | Both | Traverses AST nodes to detect member expressions. |
| `jszip` | `^3.10.1` | MIT | Extension | In-memory decompression of `.xpi` / `.zip` archives. |
| `@playwright/test` | `^1.40.0` | Apache 2.0 | Dev / Test | Browser automation for UI verification. |
| `web-ext` | `^7.11.0` | MPL 2.0 | Dev / Test | Mozilla's official CLI tool for linting and packaging. |

---

## 3. Permissions & Access Control Matrix

PermAudit adheres strictly to the principle of least privilege. Its access model is divided into:

### 3.1 PermAudit's Own Manifest Access (Zero Permissions)
```json
{
  "manifest_version": 3,
  "name": "PermAudit — Extension Security Auditor",
  "permissions": [],
  "host_permissions": [],
  "browser_specific_settings": {
    "gecko": {
      "id": "permaudit-prototype@local.test",
      "strict_min_version": "109.0"
    }
  }
}
```
- **API Permissions:** `None` (0 permissions requested).
- **Host Permissions:** `None` (0 domains requested).
- **Network Access:** PermAudit initiates **zero outbound HTTP or WebSocket connections**.
- **Storage:** Uses ephemeral in-memory state; does not read or write to persistent browser profile storage.

### 3.2 Operating System & Local File Access
- **Archive Ingestion:** Reads user-selected files only via standard HTML5 `<input type="file">` and HTML5 Drag-and-Drop API.
- **Report Generation:** Generates downloadable reports using browser `Blob` URLs (`URL.createObjectURL(blob)`) with `<a download="...">`. No `downloads` permission is required.

---

## 4. Setup & Verification Runbook

### Step 1: Clone & Install
```powershell
# Navigate to project root
cd "k:\projects\main project"

# Install dependencies
npm install
```

### Step 2: Verify Automated Tests
```powershell
# Run the 48 unit and fixture regression tests
npm test
```
*Expected Output:* `tests 48 | pass 48 | fail 0 | skipped 0`

### Step 3: Load into Firefox Developer Edition
1. Launch **Firefox Developer Edition**.
2. Navigate to `about:debugging#/runtime/this-firefox`.
3. Click **"Load Temporary Add-on..."**.
4. Select `extension/manifest.json`.
5. Verify PermAudit appears under **Temporary Extensions** with zero permission warnings.

### Step 4: Verification of Offline Isolation
1. Open the Developer Tools Network panel in Firefox.
2. Run an audit on any fixture or preset.
3. Confirm that **0 network requests** are dispatched.
