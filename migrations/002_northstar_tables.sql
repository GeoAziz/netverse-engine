-- 002_northstar_tables.sql: Persistent org-scoped tables for Northstar Admin Experience

CREATE TABLE IF NOT EXISTS nv_sites (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    code TEXT NOT NULL,
    name TEXT NOT NULL,
    region TEXT NOT NULL,
    lat DOUBLE PRECISION NOT NULL,
    lon DOUBLE PRECISION NOT NULL,
    status TEXT NOT NULL DEFAULT 'healthy',
    loss_pct TEXT NOT NULL DEFAULT '0.01%',
    sensors_count INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS nv_links (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    source_site_id TEXT NOT NULL REFERENCES nv_sites(id) ON DELETE CASCADE,
    target_site_id TEXT NOT NULL REFERENCES nv_sites(id) ON DELETE CASCADE,
    status TEXT NOT NULL DEFAULT 'healthy',
    latency_ms DOUBLE PRECISION NOT NULL DEFAULT 15.0
);

CREATE TABLE IF NOT EXISTS nv_devices (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    site_id TEXT NOT NULL,
    hostname TEXT NOT NULL,
    ip_address TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'node',
    status TEXT NOT NULL DEFAULT 'online'
);

CREATE TABLE IF NOT EXISTS nv_sensors (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    site_id TEXT NOT NULL,
    name TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'online',
    last_heartbeat TIMESTAMPTZ DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS nv_incidents (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    site_id TEXT,
    title TEXT NOT NULL,
    severity TEXT NOT NULL DEFAULT 'medium',
    status TEXT NOT NULL DEFAULT 'open',
    summary TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS nv_config_drifts (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    site_id TEXT NOT NULL,
    target TEXT NOT NULL,
    policy TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'drift_detected',
    diff_text TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS nv_audit_logs (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    category TEXT NOT NULL DEFAULT 'admin',
    action TEXT NOT NULL,
    actor TEXT NOT NULL,
    target_id TEXT,
    created_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_nv_devices_org_site ON nv_devices (org_id, site_id);
CREATE INDEX IF NOT EXISTS idx_nv_sensors_org_site ON nv_sensors (org_id, site_id);
CREATE INDEX IF NOT EXISTS idx_nv_incidents_org ON nv_incidents (org_id);
CREATE INDEX IF NOT EXISTS idx_nv_audit_org ON nv_audit_logs (org_id);
