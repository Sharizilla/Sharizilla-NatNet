-- sub-portal-db (Cloudflare D1 SQLite) initial schema: 0001_init.sql

CREATE TABLE IF NOT EXISTS schema_migrations (
  version     TEXT PRIMARY KEY,
  applied_at  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS node_heartbeats (
  node_id           TEXT PRIMARY KEY,
  last_traffic_at   TEXT NOT NULL DEFAULT '',
  last_heartbeat_at TEXT NOT NULL DEFAULT '',
  last_hb_rid       TEXT NOT NULL DEFAULT '',
  bad_wal_count     INTEGER NOT NULL DEFAULT 0,
  updated_at        TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS traffic_batches (
  node_id       TEXT NOT NULL,
  report_id     TEXT NOT NULL,
  collected_at  INTEGER NOT NULL,
  accepted_at   TEXT NOT NULL,
  total_bytes   INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (node_id, report_id)
);

CREATE INDEX IF NOT EXISTS idx_traffic_batches_collected
  ON traffic_batches (collected_at);

CREATE TABLE IF NOT EXISTS traffic_slot_usage (
  node_id     TEXT NOT NULL,
  slot_key    TEXT NOT NULL,
  uid_key     TEXT NOT NULL,
  up_bytes    INTEGER NOT NULL DEFAULT 0,
  down_bytes  INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (node_id, slot_key, uid_key)
);

CREATE INDEX IF NOT EXISTS idx_slot_usage_slot
  ON traffic_slot_usage (slot_key);

CREATE TABLE IF NOT EXISTS traffic_daily_usage (
  node_id     TEXT NOT NULL,
  day_key     TEXT NOT NULL,
  uid_key     TEXT NOT NULL,
  up_bytes    INTEGER NOT NULL DEFAULT 0,
  down_bytes  INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (node_id, day_key, uid_key)
);

CREATE INDEX IF NOT EXISTS idx_daily_usage_day
  ON traffic_daily_usage (day_key);

CREATE TABLE IF NOT EXISTS traffic_monthly_usage (
  node_id     TEXT NOT NULL,
  month_key   TEXT NOT NULL,
  uid_key     TEXT NOT NULL,
  up_bytes    INTEGER NOT NULL DEFAULT 0,
  down_bytes  INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (node_id, month_key, uid_key)
);

CREATE INDEX IF NOT EXISTS idx_monthly_usage_month
  ON traffic_monthly_usage (month_key);

CREATE TABLE IF NOT EXISTS node_nic_snapshots (
  node_id              TEXT NOT NULL,
  month_key            TEXT NOT NULL,
  net_in_bytes         INTEGER NOT NULL DEFAULT 0,
  net_out_bytes        INTEGER NOT NULL DEFAULT 0,
  net_total_bytes      INTEGER NOT NULL DEFAULT 0,
  raw_net_in_bytes     INTEGER NOT NULL DEFAULT 0,
  raw_net_out_bytes    INTEGER NOT NULL DEFAULT 0,
  singbox_total_bytes  INTEGER NOT NULL DEFAULT 0,
  ram_used_mb          INTEGER,
  ram_total_mb         INTEGER,
  boot_ts              INTEGER NOT NULL DEFAULT 0,
  bad_wal_count        INTEGER NOT NULL DEFAULT 0,
  month_baselined      INTEGER NOT NULL DEFAULT 0,
  source               TEXT NOT NULL DEFAULT '',
  expires_at           TEXT NOT NULL DEFAULT '',
  captured_at          TEXT NOT NULL,
  PRIMARY KEY (node_id, month_key)
);

CREATE INDEX IF NOT EXISTS idx_nic_snapshots_month
  ON node_nic_snapshots (month_key);

CREATE TABLE IF NOT EXISTS node_nic_baselines (
  node_id       TEXT PRIMARY KEY,
  month_key     TEXT NOT NULL,
  base_in       INTEGER NOT NULL DEFAULT 0,
  base_out      INTEGER NOT NULL DEFAULT 0,
  carry_in      INTEGER NOT NULL DEFAULT 0,
  carry_out     INTEGER NOT NULL DEFAULT 0,
  last_raw_in   INTEGER NOT NULL DEFAULT 0,
  last_raw_out  INTEGER NOT NULL DEFAULT 0,
  boot_ts       INTEGER NOT NULL DEFAULT 0,
  updated_at    TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS token_access_summary (
  token_hash          TEXT PRIMARY KEY,
  visit_count         INTEGER NOT NULL DEFAULT 0,
  first_seen          TEXT NOT NULL DEFAULT '',
  last_seen           TEXT NOT NULL DEFAULT '',
  last_kv_write_ms    INTEGER NOT NULL DEFAULT 0,
  last_sub_at         TEXT NOT NULL DEFAULT '',
  last_sub_ua         TEXT NOT NULL DEFAULT '',
  last_sub_path       TEXT NOT NULL DEFAULT '',
  last_sub_write_ms   INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS token_access_ips (
  token_hash   TEXT NOT NULL,
  ip           TEXT NOT NULL,
  country      TEXT NOT NULL DEFAULT 'XX',
  city         TEXT NOT NULL DEFAULT '',
  ua           TEXT NOT NULL DEFAULT '',
  first_seen   TEXT NOT NULL,
  last_seen    TEXT NOT NULL,
  hit_count    INTEGER NOT NULL DEFAULT 1,
  PRIMARY KEY (token_hash, ip)
);

CREATE INDEX IF NOT EXISTS idx_token_ips_last_seen
  ON token_access_ips (token_hash, last_seen);

CREATE TABLE IF NOT EXISTS token_access_uas (
  token_hash   TEXT NOT NULL,
  ua           TEXT NOT NULL,
  hit_count    INTEGER NOT NULL DEFAULT 1,
  PRIMARY KEY (token_hash, ua)
);

CREATE TABLE IF NOT EXISTS portal_kv_docs (
  doc_key       TEXT PRIMARY KEY,
  payload_json  TEXT NOT NULL,
  updated_at    TEXT NOT NULL
);
