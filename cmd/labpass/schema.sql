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
