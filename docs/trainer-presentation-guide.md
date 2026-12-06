# PermAudit Prototype — Trainer Presentation Guide

Use this guide to present and demo your prototype to your trainer with complete confidence.

---

## 1. The 60-Second Elevator Pitch (Start with this)

> *"Hi! My project is **PermAudit** — an automated security and permission auditor for browser extensions.*
>
> *Today, when users install extensions, many extensions ask for sensitive permissions like browsing history or cookies that they never actually use. Worse, malicious extensions secretly read private cookies and send them to outside servers.*
>
> *I built PermAudit to solve this. It parses the extension's JavaScript code like an X-ray scanner, maps every browser API call to required permissions, spots unused permissions, and flags potential data theft — all with exact file, line, and column evidence.*
>
> *Today, I have a fully functioning prototype with **48 automated tests passing** and a **live browser extension in Firefox Developer Edition**."*

---

## 2. The 2-Minute Live Demo (What to show on screen)

### Step 1: Open the Extension in Firefox
1. Click the **PermAudit** icon in the Firefox Developer Edition toolbar (or open `extension/popup.html`).
2. **What to say:** *"Here is PermAudit running directly inside Firefox Developer Edition as a Manifest V3 extension."*

### Step 2: Show the Threat Detection (1-Click)
1. The **"Exfiltration Threat (F-11)"** preset is pre-selected.
2. Show the red banner: `🚨 HIGH RISK: Potential Data Exfiltration Detected! [CRITICAL]`.
3. Point to the details box:
   * **Sensitive Read:** `chrome.cookies.getAll` (Line 3)
   * **Network Sink:** `fetch` (Line 6)
4. **What to say:** *"Notice how it caught a real attack pattern: the code reads private session cookies on Line 3 and immediately transmits them over the internet on Line 6."*

### Step 3: Show Clean Verification (F-01)
1. Click the **"Direct API Use (F-01)"** button.
2. The banner turns green: `✓ Clean: Declared Permissions Supported By Code [VERIFIED]`.
3. Show the **Permission Decisions** table and the **Source Code Evidence** table (Line 2: `browser.history.search`).
4. **What to say:** *"Here it verified that the extension only used what it declared, and gives exact line-by-line evidence."*

### Step 4: Show Tricky Patterns (Aliases & Destructuring)
1. Click **"Namespace Alias (F-04)"** (`const b = browser; b.history.search()`).
2. Click **"Object Destructuring (F-05)"** (`const { history } = browser; history.search()`).
3. **What to say:** *"A simple regex or text search fails when developers rename the browser object. PermAudit parses the real code structure (AST) so it correctly tracks aliases like `b = browser` and object destructuring."*

### Step 5: Show the Terminal Tests
1. Run in PowerShell:
   ```powershell
   npm test
   ```
2. Point to the output: **48/48 tests passed**.
3. **What to say:** *"All 11 PRD fixtures and 48 automated test cases are passing deterministically."*

---

## 3. Key Technical Highlights (What makes it strong)

* **Real AST Parsing (Acorn):** Does not use naive regex text-matching. It builds a syntax tree with exact line and column numbers.
* **100% Safe (No Code Execution):** Uses purely static analysis. It never runs or evaluates untrusted code (`eval` and `Function` are completely prohibited).
* **Honest Handling of Dynamic Code:** When code uses dynamic lookups like `browser[variable]()`, it flags it as **Uncertain** instead of claiming false safety.
* **Dual Interface:** Runs both as a fast **Command-Line Tool** (generating standalone HTML reports) and as an **Interactive Browser Extension**.

---

## 4. Trainer Q&A Cheat Sheet (Tough Questions & Strong Answers)

### Q1: *"Why not just use regular expressions (grep/regex) to search for `browser.cookies`?"*
> **Answer:** *"Regular expressions get fooled very easily. If a developer renames the API (`const b = browser; b.cookies.get()`), destructures it (`const { cookies } = browser`), or writes the word in a comment or string, regex fails or gives false alarms. PermAudit parses real syntax trees so it tracks the actual program structure."*

### Q2: *"Can this prototype analyze any extension from the Chrome or Firefox store right now?"*
> **Answer:** *"This is a technical prototype designed to validate the AST analysis engine against 11 controlled scenarios (F-01 to F-11). Right now it audits single-file and bundled scripts. In the next phase, we will add an automatic `.zip` / `.xpi` unpacker and multi-file scope tracking."*

### Q3: *"Does PermAudit run the extension code to see what it does?"*
> **Answer:** *"No, absolutely not. Running untrusted third-party code in a sandbox can be dangerous. PermAudit is 100% static analysis — it reads code as text, parses its grammar, and inspects it without ever executing a single line."*

### Q4: *"What are the current limitations of this prototype?"*
> **Answer:** *"We documented 7 known limitations in `docs/limitations.md`:*
> 1. *Aliases across multiple different files are not resolved yet.*
> 2. *Multi-level alias chains (`const c = b; const b = browser`) resolve only one step.*
> 3. *Dynamic bracket calls (`browser[var]`) are labeled 'Uncertain' because their value is decided at runtime.*
> *Being transparent about these bounds is an explicit requirement in Section 8 of the PRD."*

---

## 5. Next Steps / Future Roadmap
1. **Packaging:** Add an `.xpi` / `.zip` file extractor to audit downloaded extension files directly.
2. **Expanded API Mapping:** Expand the dictionary from the top 5 namespaces (`history`, `cookies`, `bookmarks`, `storage`, `tabs`) to all 30+ WebExtension APIs.
3. **Store Release:** Package the extension for release on Mozilla Add-ons (AMO).
