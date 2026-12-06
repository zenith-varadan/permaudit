# PermAudit --- 4-Phase Roadmap

This roadmap organizes PermAudit into four phases. Each phase lists its
documents, development tasks, and exit conditions.

**Working principle:** AI can help with development, but every result
must be checked. Keep evidence of commands, test results, and decisions.

------------------------------------------------------------------------

## At a glance

  --------------------------------------------------------------------------
  Phase             Name              Main focus        Exit condition
  ----------------- ----------------- ----------------- --------------------
  **1**             Planning &        Prepare           Foundation documents
                    Foundation        documents,        are ready, CI
                                      project           passes, prototype
                                      structure, and    results are
                                      development       verified, and no
                                      environment.      product features
                                                        have been added.

  **2**             Theory to         Build the         36 fixtures pass
                    Practical         extension in      deterministically,
                                      small, testable   baselines are
                                      steps.            recorded, and HTML
                                                        export is safe and
                                                        offline.

  **3**             Final             Measure quality,  Actual metrics are
                    Documentation,    test security,    recorded, safety
                    Testing &         complete          tests pass, required
                    Cross-Check       documents, and    documents are
                                      review            complete, and review
                                      AI-generated      findings are
                                      work.             resolved or
                                                        documented.

  **4**             Submission &      Prepare the       The submission is
                    Seminar           submission, demo, complete and the
                                      and project       demo runs offline
                                      defence.          three times.
  --------------------------------------------------------------------------

------------------------------------------------------------------------

## Phase 1 --- Planning & Foundation

**Goal:** Prepare the project before feature development begins.

### Documents

Create or update:

-   Discovery brief
-   Ranked assumption list
-   Go/no-go decision
-   Requirements document
-   Success metrics table
-   Non-goals list
-   PRD --- polish the existing document, correct the date typo, and
    link it to the requirements
-   Prototype findings note
-   Architecture diagram
-   Architecture Decision Records (ADRs)
-   Non-functional requirements (NFR) table
-   Threat model
-   `TECH_BIBLE.md`
-   Development backlog
-   Sprint plan and milestones
-   Risk register
-   Environment and access documentation
-   `CHANGELOG-docs.md` --- start now and update it in every phase

### Development tasks

-   Create the repository structure.
-   Move the existing prototype to `legacy/prototype/`.
-   Run `npm test` on the prototype.
-   Resolve the 40-versus-48 test-count mismatch in all affected
    documents before continuing.
-   Configure CI to run linting, type checking, tests, `web-ext lint`,
    and `npm audit`.
-   Create the Manifest V3 extension scaffold.
-   Confirm that `web-ext build` produces an extension package.

### Exit conditions

-   Required foundation documents are present.
-   CI passes on a test pull request.
-   The prototype test count is verified and consistent.
-   No product feature code has been added.

### Watch-outs

-   Keep this phase limited to setup. Do not implement product features.
-   Each ADR must explain at least two alternatives that were considered
    and rejected.

------------------------------------------------------------------------

## Phase 2 --- Theory to Practical

**Goal:** Build a working end-to-end extension first, then expand its
capabilities.

### 2A --- Basic working flow

-   Port the parser, confidence logic, and co-occurrence analysis.
-   Build an archive unpacker with limits for total size, entry count,
    individual file size, and processing time.
-   Keep archive contents in memory.
-   Parse Manifest V2 and Manifest V3.
-   Separate API permissions from host permissions.
-   Discover extension entry points.
-   Run analysis in a Web Worker with a strict timeout.
-   Build the first full-tab interface:
    -   Import extension
    -   View summary
    -   Inspect evidence
    -   Export JSON
-   Connect the workflow to CI.

### 2B --- Expand the analysis

-   Expand the permission map from 5 to 15--20 namespaces.
-   Cite Firefox `schema.json` or MDN for every permission-map entry.
-   Add cross-file, top-level alias resolution.
    -   Limit this work to two days.
    -   If it cannot be completed, document the limitation.
-   Add host-permission analysis. Show evidence and suggest narrower
    access only when supported. Never guess.
-   Freeze the evidence-trail schema.
-   Add offline, escaped, deterministic HTML export.
-   Expand the test corpus from 11 to 36 fixtures, each with an expected
    result.
-   Run baseline checks using `web-ext lint` and the substring-based
    baseline.
-   Save and commit the raw baseline logs.

### Documents produced during Phase 2

-   User flows and wireframes
-   Design system and style guide --- keep it to one page
-   Key screen copy for empty, loading, error, and success states
-   Error catalogue
-   Authentication and permissions matrix for PermAudit's own manifest;
    aim for zero permissions where feasible
-   Test strategy
-   Traceability matrix linking each requirement to a named test
-   Severity definitions
-   Release criteria
-   Sprint demo and retrospective notes
-   Debugging notes --- record every significant fix
-   Known-issues list --- create and maintain it
-   `CHANGELOG-docs.md` --- update it

### Exit conditions

-   All 36 fixtures produce deterministic results.
-   Baselines have been run and their raw output is saved.
-   HTML export is offline and protected against XSS.
-   Cross-file alias resolution works or is clearly documented as a
    limitation.

### Watch-outs

-   Do not add permission mappings without reliable references.
-   Stop cross-file alias work after two days. Document any remaining
    limitation.
-   Do not accept baseline results without raw logs.
-   Do not change the evidence schema without an approved decision.

------------------------------------------------------------------------

## Phase 3 --- Final Documentation, Testing & Cross-Check

**Goal:** Measure the extension, test its safety, complete the
documents, and review the results.

### Testing and hardening

Create a metrics script to measure:

-   Precision
-   Recall
-   F1 score
-   False-positive rate
-   High-confidence accuracy
-   Median analysis time
-   95th-percentile analysis time
-   Unsupported-pattern percentage

Report actual results for each corpus group.

Run safety tests for:

-   Archive bombs and each archive limit
-   Path traversal
-   XSS in reports
-   Parser timeouts
-   Oversized files

Polish the interface:

-   Add filters for finding type and confidence.
-   Add the host-permission view.
-   Complete an accessibility review.
-   Rehearse the demo three times offline.

### Final documents

-   Test report
-   Triaged bug list
-   Performance and security test results
-   UAT plan --- include internal testing and 2--3 peer reviewers
-   UAT report
-   Feedback log
-   Final known-issues list
-   Sign-off record --- self-review and trainer review
-   Release checklist
-   Rollback plan --- explain how to downgrade the extension version
-   Runbooks:
    -   Analysis hangs
    -   Malformed archive
-   Postmortem template --- complete it only if an incident occurs
-   `CHANGELOG-docs.md` --- update it

### AI cross-check

Review the completed documents and project outputs. Require evidence for
every claim.

1.  **Number check:** Match every count against actual `npm test` or
    `npm run eval` output. Correct all mismatches.
2.  **Claim check:** Link every reported result to a file containing its
    raw output. Never describe a target as achieved before it is
    measured.
3.  **Contradiction check:** Compare the limitations, results, and other
    project documents. Resolve conflicting statements. F-11 is a
    co-occurrence heuristic, not taint analysis.
4.  **Line-number check:** Verify every file and line reference against
    the actual fixture. Correct the known sink-line mismatch.
5.  **Scope check:** Mark each PRD acceptance criterion as complete,
    partially complete, or not complete. Give a reason for every partial
    or incomplete item.
6.  **Wording check:** Use cautious terms such as "potential". Do not
    say "proves". Describe the evaluation as a feasibility check on 36
    synthetic fixtures, not as real-world precision.

Record the outcome in the known-issues list and limitations document. Do
not hide unresolved issues in the demo script.

### Exit conditions

-   Metrics are reported as measured results.
-   All safety tests pass.
-   All required final documents are present.
-   The AI cross-check is complete.
-   Every mismatch is fixed or documented.
-   The demo runs offline three times.

### Watch-outs

-   Reject results without supporting raw output.
-   Run the demo yourself three times on a clean clone.
-   Do not describe F-11 as taint analysis. It is a co-occurrence
    heuristic.

------------------------------------------------------------------------

## Phase 4 --- Submission & Seminar

**Goal:** Package the project and prepare to demonstrate and defend it.

### Documents

-   Next-cycle backlog and roadmap
-   Final `CHANGELOG-docs.md`
-   `DELIVERY_STATUS.md` --- list every acceptance criterion as
    complete, partially complete, or not complete. Give a reason for
    each status.
-   Demo script

### Submission tasks

-   Prepare the package with source code, tests, measured results, and
    documentation.
-   Create the seminar presentation using `DELIVERY_STATUS.md` and the
    test report.
-   Do not add new claims to the presentation.
-   Rehearse the demo three times offline.
-   Prepare for challenging questions from the trainer.

### Exit conditions

-   The submission package is complete.
-   The demo runs offline three times on a clean setup.
-   Every presentation claim links to a document or raw test result.

### Watch-outs

-   Do not add features during this phase.
-   Focus on packaging, demonstration, and defence.
-   Present evidence and limitations clearly. The seminar is a project
    defence, not a sales pitch.

------------------------------------------------------------------------

## Documents that are not applicable

Record the reasons in `DELIVERY_STATUS.md`.

-   **Schema (ERD, DDL), index list, and migration plan:** The project
    has no database; it uses JSON configuration.
-   **OpenAPI specification:** The tool is local and has no network API.
-   **Dashboards and alert configuration:** Telemetry is prohibited by
    the privacy requirements.
-   **SLO dashboard:** The project is not a live service.
-   **30-day and 90-day post-launch reviews, maintenance calendar:** No
    production deployment is planned during the course period. Cover
    future maintenance in the next-cycle roadmap.
-   **Postmortems:** Keep a template. Complete it only if an incident
    occurs.

------------------------------------------------------------------------

## Scope-cut order

If the schedule slips, reduce scope in this order:

1.  Audit-history comparison
2.  Taint flows --- keep F-11 as a co-occurrence heuristic
3.  Dangerous-combination rules
4.  Real-world corpus expansion
5.  HTML export

**Do not cut:**

-   Archive package-safety limits
-   Evidence display
-   Confidence classification
-   Core evaluation
-   Minimum requirements

------------------------------------------------------------------------

## Verification protocol

Use this checklist after every development step.

1.  **Tests:** Save the raw `npm test` output and verify the test count.
2.  **Security scan:** Search for `eval`, `Function`, `vm`, `fetch`,
    `XMLHttpRequest`, `innerHTML`, and `fs.`. Every match must be absent
    or justified.
3.  **Determinism:** For analyzer changes, compare two runs. The outputs
    must match.
4.  **Scope:** Confirm that changes affect only the files listed for the
    task.
5.  **Manifest:** Confirm that no new permissions, `unsafe-eval`, or
    remote URLs were added.

**If any check fails, stop. Do not continue until the failure is
understood and resolved.**

### Required instructions for every AI development task

Start each task with:

> Read `TECH_BIBLE.md` and the ADRs first. Do not use `eval`,
> `Function`, `vm`, or dynamic imports. Do not make network requests or
> add telemetry. Do not write extracted content to disk. Render
> untrusted strings as text. Keep output deterministic. Do not add
> features outside the approved task.

End each task with:

> Show the exact verification commands and provide their raw output.

------------------------------------------------------------------------

## Daily workflow

-   **Daily check-in (5 minutes):** Record completed work, blockers, and
    changes. Decide whether to unblock, adjust, or reduce scope.
-   **After each development step:** Review the five verification
    checks. Record a pass, conditional pass, or failure, with a reason.
-   **At the end of each phase:** Check every exit condition.
-   **Before the seminar:** Rehearse challenging trainer questions and
    prepare evidence-based answers.

------------------------------------------------------------------------

## Start now --- three actions

1.  Run `npm test` on the existing prototype. Record the actual test
    count. Resolve the 40-versus-48 mismatch in `prototype-results.md`
    and `trainer-presentation-guide.md`.
2.  Create the project tracker using the Phase 1 tasks in this roadmap.
    Set all tasks to **Not started** until verified.
3.  Identify the first blocker before asking the AI to create the
    project scaffold.

**Do not begin feature development until Phase 1 exit conditions are
met.**
