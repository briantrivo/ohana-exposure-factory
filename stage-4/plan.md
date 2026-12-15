# Stage 4 Plan: Amendments, Withdrawals, Late Scans, Known / as_of, and Acceptances

- Implement advisory amendments (`POST /advisories/{id}/amendments`) and withdrawals (`POST /advisories/{id}/withdrawal`).
- Support `since` in advisory exploit flags (`POST /advisories/{id}/exploited`).
- Implement moment-based exposure evaluation, late scan rules (up to 14 days stale allowed for scans), and `known` parameter for time travel.
- Implement risk acceptances (`POST /acceptances`) and accepted risk weighting / overdue / Rule 4 handling.
- Support importing stage-3 exports and comprehensive quarter playback.
