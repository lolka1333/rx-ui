-- Settings › Root CAs: the certificates the core (and, optionally, the panel)
-- trusts on top of, or instead of, the ones the image ships.
--
-- `trust_cas` holds the operator's own CAs, one certificate per row, keyed by
-- the SHA-256 of its DER (upper-case hex pairs joined by ':').
CREATE TABLE trust_cas (
    fingerprint TEXT    NOT NULL PRIMARY KEY,
    pem         TEXT    NOT NULL,
    enabled     INTEGER NOT NULL DEFAULT 1,
    added_at    TEXT    NOT NULL DEFAULT (datetime('now'))
);

-- System roots switched off, by the same fingerprint. A root the image stops
-- shipping keeps its row: a later image may bring it back.
CREATE TABLE trust_system_disabled (
    fingerprint TEXT NOT NULL PRIMARY KEY
);

-- `system_roots` = 0: the core trusts only the operator's CAs.
-- `for_panel` = 1: the panel's own HTTPS requests (nodes, downloads) verify
-- against the same set.
CREATE TABLE trust_settings (
    id           INTEGER NOT NULL PRIMARY KEY CHECK (id = 1),
    system_roots INTEGER NOT NULL DEFAULT 1,
    for_panel    INTEGER NOT NULL DEFAULT 1
);
INSERT INTO trust_settings (id) VALUES (1);
