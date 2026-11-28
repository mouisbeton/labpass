CREATE TABLE IF NOT EXISTS item_metrics (
 item_id TEXT PRIMARY KEY REFERENCES items(id) ON DELETE CASCADE,
 source TEXT NOT NULL, original_bytes INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS copy_metrics (
 copy_id TEXT PRIMARY KEY REFERENCES copies(id) ON DELETE CASCADE,
 encrypted_bytes INTEGER NOT NULL, encrypt_ns INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS blob_deletions (path TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS benchmark_runs (
 id INTEGER PRIMARY KEY, mode TEXT NOT NULL, started TEXT NOT NULL, finished TEXT,
 state TEXT NOT NULL, progress INTEGER NOT NULL DEFAULT 0, result TEXT,
 heartbeat INTEGER NOT NULL DEFAULT (unixepoch())
);
CREATE UNIQUE INDEX IF NOT EXISTS benchmark_single_run ON benchmark_runs(state) WHERE state='running';
