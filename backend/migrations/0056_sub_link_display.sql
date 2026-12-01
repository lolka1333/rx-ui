-- How the subscription link is shown. The panel builds it from the address the
-- admin opens, which carries the panel's own port and scheme: right for a panel
-- clients reach directly, wrong behind a reverse proxy on 443, where clients
-- need https and no port. Neither can be assumed, so both are switches.
--
-- Off by default: existing installs keep the link exactly as before.
ALTER TABLE panel_settings ADD COLUMN sub_link_hide_port INTEGER NOT NULL DEFAULT 0;
ALTER TABLE panel_settings ADD COLUMN sub_link_force_https INTEGER NOT NULL DEFAULT 0;
