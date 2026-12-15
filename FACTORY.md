# `FACTORY.md` — OhanaNeonSquad 3-Seat Autonomous Software Factory

## 1. Factory Topology & Seats
OhanaNeonSquad operates a strict three-seat separation-of-duties pipeline inside **Band Desktop**:

1. **`coordinator` (`mandates/coordinator.md`)** — Task owner & specification dispatcher. Verifies seat presence, pastes full stage specifications verbatim into structured handoffs, enforces sequential stage progression, blocks history rewriting, and requires independent verification sign-off before declaring a stage complete.
2. **`implementer` (`mandates/implementer.md`)** — Spec-first systems builder. Reads the full specification, architects deterministic containerized services (`Dockerfile` + `RUN.md`), preserves prior-stage contracts, commits forward-only revisions on `main`, and hands off commit SHAs + check outputs.
3. **`reviewer` (`mandates/reviewer.md`)** — Independent black-box QA auditor. Evaluates the running service and source strictly against the full specification without editing implementation code, verifies prior-stage regressions and edge cases, and returns either structured `REJECTED` defect reports or `APPROVED` sign-off.

## 2. Failure Catching & Bounded Recovery Loop
- If `@reviewer` detects any spec deviation, latency bottleneck, persistence bug across restarts, concurrency race, or missing UI selector, `@reviewer` rejects to `@implementer` with reproducible evidence.
- `@implementer` diagnoses root cause, fixes forward with a new Git commit (no `--amend`/`rebase`/`squash`), and re-submits for independent verification until `@reviewer` issues `APPROVED`.

## 3. Execution Metrics, Model Spend & Defects Caught *(To Be Completed Post-Run)*
- **Seats & Runtimes:** `coordinator` / `implementer` / `reviewer` (update exact runtime/model versions shown in Band Desktop).
- **Stage Progress & Delivery Timing:** Record timestamps of first and final room messages per stage.
- **Usage / Spend:** Export via `python -m harness usage <WORKSPACE> --out usage.json` (plus provider cost notes if external to Claude Code/Codex).
- **Notable Bad Results Caught by `@reviewer`:** Document reproducible bug(s) caught and fixed during the run for `FACTORY.md` and the presentation PDF.
