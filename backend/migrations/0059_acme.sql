-- Certificates the panel issues itself, from Let's Encrypt, over ACME.
--
-- One account per directory (the CA's entry URL): `credentials` is its private
-- key and id, as the client library serialises them. Made on the first issue.
CREATE TABLE acme_account (
    directory   TEXT NOT NULL PRIMARY KEY,
    credentials TEXT NOT NULL
);

-- One certificate per domain, PEM: `cert` is the whole chain. Inbounds refer to
-- it by the domain, and the files the core reads are written out of here, so a
-- backup carries them. Times are unix seconds.
--
-- `last_error` is why the last renewal failed, empty when it did not;
-- `last_attempt` is when it was tried, so a failing one is not retried hourly.
CREATE TABLE acme_certs (
    domain       TEXT    NOT NULL PRIMARY KEY,
    directory    TEXT    NOT NULL,
    cert         TEXT    NOT NULL,
    key          TEXT    NOT NULL,
    not_before   INTEGER NOT NULL,
    not_after    INTEGER NOT NULL,
    last_attempt INTEGER NOT NULL DEFAULT 0,
    last_error   TEXT    NOT NULL DEFAULT ''
);
