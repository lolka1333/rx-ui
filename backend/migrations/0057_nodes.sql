-- Nodes: panels that manage other panels.
--
-- `node_key_hash` is THIS panel's side: the SHA-256 (hex) of the key a main
-- panel presents to manage it. Empty = no key issued, node access off. Only the
-- hash is kept; the key itself is shown once, when it is issued.
ALTER TABLE panel_settings ADD COLUMN node_key_hash TEXT NOT NULL DEFAULT '';

-- The other side: the panels THIS one manages. `url` is the node panel's base
-- (scheme, host, port and its URL prefix, if any); `api_key` is the key that
-- node issued, kept as is because it is sent with every request.
--
-- `contents` is the node's inbounds and clients as last read (JSON), so a
-- restart while a node is down still knows its clients — their rows on the
-- Clients page, their subscription tokens. `traffic_at` is when its traffic was
-- last read successfully (UTC, datetime('now')).
CREATE TABLE nodes (
    id           TEXT    NOT NULL PRIMARY KEY,
    name         TEXT    NOT NULL,
    url          TEXT    NOT NULL,
    api_key      TEXT    NOT NULL,
    insecure_tls INTEGER NOT NULL DEFAULT 0,
    created_at   TEXT    NOT NULL DEFAULT (datetime('now')),
    traffic_at   TEXT,
    contents     TEXT    NOT NULL DEFAULT ''
);

-- Every node's per-client traffic, as last read: the node's own lifetime
-- totals for an email and its rates at the last poll. A user taken off a node
-- keeps its row with `gone = 1` — what it used there still counts against its
-- limit until a traffic reset zeroes it; dropping the row would hand the bytes
-- back. Deleting the node takes its rows with it.
CREATE TABLE node_client_traffic (
    node_id        TEXT    NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    email          TEXT    NOT NULL,
    uplink_total   INTEGER NOT NULL DEFAULT 0,
    downlink_total INTEGER NOT NULL DEFAULT 0,
    uplink_bps     INTEGER NOT NULL DEFAULT 0,
    downlink_bps   INTEGER NOT NULL DEFAULT 0,
    online         INTEGER NOT NULL DEFAULT 0,
    gone           INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (node_id, email)
);

-- A node's subscription links for a user (JSON array), as last built by the
-- node: served for a few minutes without asking again, and for as long as the
-- node is unreachable. `row_ids` are the node rows they were built from; once
-- the user's rows there change (an inbound added, a row switched off), the
-- links are asked for again at once.
CREATE TABLE node_sub_links (
    node_id    TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    email      TEXT NOT NULL,
    links      TEXT NOT NULL,
    row_ids    TEXT NOT NULL DEFAULT '',
    fetched_at TEXT NOT NULL DEFAULT (datetime('now')),
    PRIMARY KEY (node_id, email)
);

-- This panel's subscription tokens of users moved off it onto nodes only: their
-- rows here are gone, and with them the token, but the URL in the user's app
-- must keep working — it now resolves to the nodes' links. A token goes when the
-- user's subscription is rotated, or once the user is on no server at all.
CREATE TABLE node_user_tokens (
    token TEXT NOT NULL PRIMARY KEY,
    email TEXT NOT NULL
);

-- What a user used on THIS panel before it was moved onto nodes only: its rows
-- here are gone, but the bytes still count against its limit, like a node's
-- `gone` row. A traffic reset zeroes it; it goes with the user once the user is
-- on no server at all.
CREATE TABLE departed_traffic (
    email          TEXT    NOT NULL PRIMARY KEY,
    uplink_total   INTEGER NOT NULL DEFAULT 0,
    downlink_total INTEGER NOT NULL DEFAULT 0
);
