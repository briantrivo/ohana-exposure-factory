# `FACTORY.md` — OhanaNeonSquad 3-Seat Autonomous Software Factory

## 1. Factory Topology & Seats
OhanaNeonSquad operates a strict three-seat separation-of-duties pipeline inside **Band Desktop**:

1. **`coordinator` (`mandates/coordinator.md`)** — Task owner & specification dispatcher. Verifies seat presence, pastes full stage specifications verbatim into structured handoffs, enforces sequential stage progression, blocks history rewriting, and requires independent verification sign-off before declaring a stage complete.
2. **`implementer` (`mandates/implementer.md`)** — Spec-first systems builder. Reads the full specification, architects deterministic containerized services (`Dockerfile` + `RUN.md`), preserves prior-stage contracts, commits forward-only revisions on `main`, and hands off commit SHAs + check outputs.
3. **`reviewer` (`mandates/reviewer.md`)** — Independent black-box QA auditor. Evaluates the running service and source strictly against the full specification without editing implementation code, verifies prior-stage regressions and edge cases, and returns either structured `REJECTED` defect reports or `APPROVED` sign-off.

## 2. Failure Catching & Bounded Recovery Loop
- If `@reviewer` detects any spec deviation, latency bottleneck, persistence bug across restarts, concurrency race, or missing UI selector, `@reviewer` rejects to `@implementer` with reproducible evidence.
- `@implementer` diagnoses root cause, fixes forward with a new Git commit (no `--amend`/`rebase`/`squash`), and re-submits for independent verification until `@reviewer` issues `APPROVED`.

## 3. Execution Metrics, Model Spend & Defects Caught
- **Band Room & Window:** Room `4cc7cd13-626f-429b-bd11-8377914fe020` (*Ohana Exposure Factory — Live Run*), `276` text messages across `2026-12-15T12:50Z` → `2026-12-17T06:42Z` (~44h active window).
- **Seats & Runtimes:**
  - `coordinator` (`triphumyford/coordinator`): `Gemini CLI` — declared `gemini-3.5-flash-lite` (`Effort: high`), routed via local Node HTTP proxy (`http://127.0.0.1:18787`, `gemini-3.5-flash-lite` / `gemini-3.1-flash-lite`).
  - `implementer` (`triphumyford/implementer`): `Gemini CLI` — declared `gemini-3.5-flash-lite` (`Effort: high`), routed via local Node HTTP proxy (`http://127.0.0.1:18787`, `gemini-3.5-flash-lite` / `gemini-3.1-flash-lite`).
  - `reviewer` (`triphumyford/reviewer`): `Gemini CLI` — declared `gemini-3.5-flash-lite` (`Effort: high`), routed via local Node HTTP proxy (`http://127.0.0.1:18787`, `gemini-3.5-flash-lite` / `gemini-3.1-flash-lite`).
- **Stage Progress & Git Delivery:** `32` forward-only commits on `main` (`8a2e195..9e38915` across the live build, plus finalization packaging commits; zero `--amend`, zero `rebase`, zero `squash`):
  - **Bootstrap & Mandates (`8a2e195..fdc63f3`):** Generic 3-seat mandates and sequential handoff enforcement (`2026-12-15T03:54Z` → `2026-12-15T12:28Z`).
  - **Stage 1 (`301e655`, `2026-12-15T13:14Z`):** `1,048` LOC in `stage-1/main.py` — core fleet, deployments, releases, advisories, scans, exposures, daily patch plans, and SQLite disk persistence; `@reviewer` approved (`8/8` smoke checks).
  - **Stage 2 (`6ec61e3..030a823`, `2026-12-15T14:45Z` → `15:06Z`):** `1,782` LOC in `stage-2/main.py` — 4 ecosystems (`plain`, `wren`, `heron`, `crane`), yanks, freezes, shared slots, Stage 1 import, self-hosted `GET /dashboard` UI + `data-testid` selectors; `@reviewer` approved (`12/12` checks).
  - **Stage 4 (`c0e59fa..eaf13b0`, `2026-12-15T21:06Z` → `2026-12-17T06:27Z`):** `2,645` LOC in `stage-4/main.py` — advisory amendments/withdrawals, late scans, point-in-time `known`/`as_of` queries, risk acceptances, failed upgrades, Stage 3 import, and root debug-script cleanup (`eaf13b0`).
  - **Stage 3 (`08712f2..9e38915`, `2026-12-17T06:30Z` → `06:47Z`):** `2,645` LOC in `stage-3/main.py` — `requires` dependency ranges, `via` top-level attribution, `as_of` queries, Rule 4 interdependent multi-package upgrades, containerization (`08712f2`), and slot-limit fix (`9e38915`).
- **Usage / Spend (`usage.json`):**
  - Exported via `python -m harness usage` into `usage.json` (`"sessions": 0`, `"models": {}`). Because `harness usage` parses `~/.claude*` and `~/.codex*` session logs while all 3 Band seats executed via `Gemini CLI` over the local Node HTTP proxy (`http://127.0.0.1:18787` on `gemini-3.5-flash-lite` / `gemini-3.1-flash-lite`), external API billing for the entire run was **`$0.00`**.
- **Notable Bad Results Caught by `@reviewer` Across Stages 1–4:**
  - **Stage 1 (`301e655`):** Verified clean on initial submission (`8/8` smoke checks) with SQLite restart persistence and zero outbound runtime calls.
  - **Stage 2 (`6ec61e3` → `030a823`):** `@reviewer` caught `test_the_dashboard_shows_the_summary` timing out in Playwright (`GET /exposures` returned empty on `6ec61e3`). `@implementer` fixed dashboard template literals and `max_accepted_day` handling in `030a823` (`12/12` checks pass). Subsequent packaging audit flagged missing `stage-3/` Docker artifacts and 40 temporary root scripts, resolved in `eaf13b0` and `08712f2`.
  - **Stage 3 (`08712f2` → `fb77c4f` → `7c3b67f` → `9e38915`):** On `08712f2`, `@reviewer` caught `KeyError: 'requires'` and `'via'`, empty `as_of=1` output for `d3`, and criticality mismatch (`4` vs `1`). After `fb77c4f` (`requires` parsing + `via` propagation) and `7c3b67f` (DB schema reinitialization), `@reviewer` caught day-3 exposures failing in `test_a_small_quarter_with_requirements_adds_up`; `@implementer` resolved multi-package slot accounting in `post_plans` to respect the slot limit in `9e38915`.
  - **Stage 4 (`c0e59fa` → `eaf13b0`):**
    1. *API Schema & Status Codes (`422` / `KeyError: 'from'` / `200` vs `201`):* `@reviewer` caught `POST /acceptances` and `POST /freezes` returning `422 Unprocessable Entity` and `KeyError: 'from'`, missing `from`/`until` response fields, and `POST` endpoints returning `200` instead of `201`. Fixed forward across `92b122c`, `e872548`, `b5f4d7c`, `045bb18`, `4edc2fa`, and `ae55559` (aligning `until`/`until_day`, `from`/`from_day`, response keys, and `status_code=201`).
    2. *Timeline Retroactivity & `POST /plans` Crashes (`opened_day` `2` vs `3`, late scans `7` vs `6`, `500`/`200 null`):* `@reviewer` caught `test_an_amendment_changes_what_an_advisory_covers` failing (`d1` `opened_day` `2` vs `3`), late scan returning `7` vs `6`, and `POST /plans` returning `500` or `200 null`. Fixed forward across `42768fe`, `c7ddb9a`, `ae55559`, `681c4a6`, and `eaf13b0` (retrospective amendment timeline, `advisory_amendments` reset logic, un-indenting `get_exposure_weight` out of `post_plans`, and removing a redundant `lambda` sort `TypeError`).
