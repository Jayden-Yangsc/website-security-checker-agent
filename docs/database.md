# Database design

MySQL 8, database `website_security_checker`. Schema lives in
`server/database/schema.sql` and is safe to re-run.

## `scans`

One row per completed scan (classic or agent), written by
`server/db/scanHistory.js` when `DB_HOST`/`DB_USER`/`DB_NAME` are
configured and read back by `GET /api/history` and `GET /api/history/:id`.
Persistence is opt-in: without a database the scanner and agent run as-is,
and a database failure never fails a scan.

| Column      | Type               | Notes                                              |
| ----------- | ------------------ | -------------------------------------------------- |
| `id`        | BIGINT UNSIGNED PK | Auto-increment                                     |
| `url`       | VARCHAR(2048)      | URL as submitted by the user                       |
| `final_url` | VARCHAR(2048) NULL | URL after following redirects                      |
| `score`     | TINYINT UNSIGNED   | Overall score 0–100 (CHECK constraint)             |
| `results`   | JSON NULL          | Full result: kind, grade, mode, checks, certificate, and for agent scans the tool-call trace and report |
| `created_at`| TIMESTAMP          | Defaults to insertion time; indexed for history listing |

The detailed output is stored as JSON because the set of checks and tools
will grow over time; score and timestamps stay as real columns so history
can be sorted and charted without parsing JSON. `kind`/`grade`/`mode` are
read out of the JSON with `JSON_EXTRACT` for the history list.
