# Database design

MySQL schema lives in `server/database/schema.sql`. The `scans` table is
designed to store each scan's URL, final URL, 0-100 score and the full
JSON result (for the agent edition that includes the tool-call trace).
Persistence is on the roadmap; the scanner and agent currently run
without a database.
