CREATE TABLE IF NOT EXISTS users (
        id TEXT PRIMARY KEY,
        username TEXT UNIQUE NOT NULL,
        login_key BLOB NOT NULL,
        salt BLOB NOT NULL,
        access_until TEXT NOT NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    );

CREATE TABLE IF NOT EXISTS items (
        id TEXT PRIMARY KEY,
        user_id TEXT NOT NULL,
        filename_enc BLOB NOT NULL,
        mime_type_enc BLOB NOT NULL,
        sha256_orig TEXT NOT NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
    );

CREATE TABLE IF NOT EXISTS wrapped_keys (
        item_id TEXT NOT NULL,
        cipher TEXT NOT NULL,
        wrapped_secret BLOB NOT NULL,
        PRIMARY KEY (item_id, cipher),
        FOREIGN KEY (item_id) REFERENCES items (id) ON DELETE CASCADE
    );

CREATE TABLE IF NOT EXISTS copies (
        id TEXT PRIMARY KEY,
        item_id TEXT NOT NULL,
        cipher TEXT NOT NULL,
        blob_path TEXT NOT NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (item_id) REFERENCES items (id) ON DELETE CASCADE
    );

CREATE TABLE IF NOT EXISTS records (
        user_id TEXT NOT NULL,
        record_id TEXT NOT NULL,
        cipher TEXT NOT NULL,
        blob BLOB NOT NULL,
        wrapped_secret BLOB NOT NULL,
        PRIMARY KEY (user_id, record_id, cipher),
        FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
    );

CREATE TABLE IF NOT EXISTS consents (
        user_id TEXT NOT NULL,
        version TEXT NOT NULL,
        agreed_at TEXT NOT NULL,
        age_confirmed INTEGER NOT NULL,
        withdrawn_at TEXT,
        FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
    );

CREATE TABLE IF NOT EXISTS user_keys (
    user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    public_key BLOB NOT NULL,
    private_sealed BLOB NOT NULL,
    fingerprint TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS share_requests (
    id TEXT PRIMARY KEY,
    requester_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    owner_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    purpose TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('pending','approved','rejected','revoked','expired')),
    token TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    decided_at INTEGER,
    expires_at INTEGER,
    CHECK(requester_id <> owner_id)
);
CREATE INDEX IF NOT EXISTS shares_by_requester ON share_requests(requester_id,owner_id,status);
CREATE INDEX IF NOT EXISTS shares_by_owner ON share_requests(owner_id,status);
CREATE TABLE IF NOT EXISTS share_items (
    share_id TEXT NOT NULL REFERENCES share_requests(id) ON DELETE CASCADE,
    item_id TEXT NOT NULL,
    file_id TEXT REFERENCES items(id) ON DELETE CASCADE,
    PRIMARY KEY(share_id,item_id),
    CHECK((item_id='profile' AND file_id IS NULL) OR (item_id<>'profile' AND file_id IS NOT NULL AND file_id=item_id))
);
CREATE INDEX IF NOT EXISTS share_items_by_file ON share_items(file_id);
CREATE TABLE IF NOT EXISTS share_keys (
    share_id TEXT NOT NULL REFERENCES share_requests(id) ON DELETE CASCADE,
    holder_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    wrapped_key BLOB NOT NULL,
    PRIMARY KEY(share_id,holder_id)
);
CREATE TABLE IF NOT EXISTS share_grants (
    share_id TEXT NOT NULL,
    item_id TEXT NOT NULL,
    kind TEXT NOT NULL CHECK(kind IN ('data','meta')),
    wrapped_secret BLOB NOT NULL,
    PRIMARY KEY(share_id,item_id,kind),
    FOREIGN KEY(share_id,item_id) REFERENCES share_items(share_id,item_id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS share_events (
    id INTEGER PRIMARY KEY,
    share_id TEXT NOT NULL REFERENCES share_requests(id) ON DELETE CASCADE,
    actor_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    action TEXT NOT NULL CHECK(action IN ('requested','approved','rejected','imported','viewed','revoked')),
    item_id TEXT,
    at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS share_events_by_share ON share_events(share_id,id);
CREATE TABLE IF NOT EXISTS signing_keys (
    user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    public_key BLOB NOT NULL,
    private_sealed BLOB NOT NULL,
    cert_der BLOB NOT NULL,
    fingerprint TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
