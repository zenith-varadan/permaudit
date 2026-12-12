# PermAudit Project Rules

## GitHub Version Control
- Maintain version control on `origin/main` (`https://github.com/zenith-varadan/permaudit`) after verified code, test, or UI changes.
- Before committing, check `git status --short` and verify `.gitignore` excludes internal docs (`docs/`, `required docs for project report/`, `TECH_BIBLE.md`, `*PRD*.md`, `*.pptx`), old prototype copies, `dist/`, `node_modules/`, and test screenshots (`screenshot*.png`).
- Only commit and push source code (`extension/`, `src/`, `scripts/`, `test/`, `eval/`, `data/`, `fixtures/`) and essential repo files (`README.md`, `.gitignore`, `package.json`, `package-lock.json`, `AGENTS.md`).
- Run `npm test` (and `npm run test:ui` for UI changes) before committing and pushing.
