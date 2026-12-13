-- Private keys use envelope encryption: each is encrypted with its own random
-- data key (DEK), and the DEK stored as an encryption twice. Once w/ user's password
-- derived key, and once with the escrow's public key. 
-- This allows the escrow to recover the DEK and decrypt

CREATE TABLE IF NOT EXISTS users (
    email               TEXT PRIMARY KEY,
    is_admin            INTEGER NOT NULL DEFAULT 0,

    password_salt       BLOB NOT NULL,
    password_hash       BLOB NOT NULL,

    public_key_pem      TEXT NOT NULL,

    -- Private key encrypted with the DEK
    private_key_enc     BLOB NOT NULL,

    -- DEK encrypted w/ a key using the user's password 
    kek_salt            BLOB NOT NULL,
    dek_wrapped_user    BLOB NOT NULL,

    -- DEK encrypted w/ the escrow's PK
    dek_wrapped_escrow  BLOB NOT NULL,

    created_at          TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- Every private key retrieval is recorded here. Escrow is only acceptable if
-- the escrow agent is accountable: users can see when their key was recovered.
CREATE TABLE IF NOT EXISTS audit_log (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    actor_email   TEXT NOT NULL,   -- who retrieved the key
    target_email  TEXT NOT NULL,   -- whose key it was
    action        TEXT NOT NULL,   -- 'self_retrieval' or 'escrow_recovery'
    created_at    TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
