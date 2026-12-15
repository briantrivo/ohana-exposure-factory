# OhanaNeonSquad — Dark Factory (`Exposure` Track)

- **Team:** `OhanaNeonSquad` (`Trí Võ / @briantrivo`)
- **Track:** `Exposure` (Starfield Labs × BAND Dark Factory Hackathon)
- **Rules Guide:** All stage artifacts inside `stage-1/`..`stage-4/` are produced strictly inside a fresh **Band Desktop** collaboration room (`room.json`) using the 3 generic mandates under `mandates/`.

## Repository Structure
- `FACTORY.md` — Factory architecture, 3-seat coordination design, failure-recovery workflow, and observed run metrics/spend.
- `mandates/` — Strictly generic agent seat mandates (`coordinator.md`, `implementer.md`, `reviewer.md`).
- `room.json` — Complete Band Desktop room export (`Download full session`, placed here after room execution).
- `usage.json` — Token/model usage summary exported via `python -m harness usage`.
- `stage-1/` .. `stage-4/` — Containerized stage implementations built by the Band seats (`Dockerfile`, `RUN.md`, service source).
