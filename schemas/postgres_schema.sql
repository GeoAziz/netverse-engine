-- Canonical PostgreSQL Transactional Schema (NV-S0-03)
-- Separate from Firestore data migration.

CREATE TABLE IF NOT EXISTS organizations (
    id UUID PRIMARY KEY,
    name TEXT NOT NULL,
    retention_days INTEGER NOT NULL DEFAULT 90,
    status TEXT NOT NULL DEFAULT 'active',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS users (
    uid TEXT PRIMARY KEY,
    email TEXT,
    role TEXT NOT NULL DEFAULT 'viewer',
    tenant_id UUID REFERENCES organizations(id),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS networks (
    id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES organizations(id),
    name TEXT NOT NULL,
    cidr TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS agents (
    agent_id TEXT PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES organizations(id),
    network_id UUID NOT NULL REFERENCES networks(id),
    agent_type TEXT NOT NULL,
    cert_fingerprint TEXT,
    status TEXT NOT NULL DEFAULT 'offline',
    last_heartbeat TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS agent_revocations (
    agent_id TEXT PRIMARY KEY REFERENCES agents(agent_id),
    reason TEXT NOT NULL,
    revoked_by TEXT NOT NULL,
    revoked_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS devices (
    device_id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES organizations(id),
    network_id UUID NOT NULL REFERENCES networks(id),
    identity_confidence DOUBLE PRECISION NOT NULL DEFAULT 0.5,
    lifecycle_status TEXT NOT NULL DEFAULT 'active',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS device_sightings (
    id BIGSERIAL PRIMARY KEY,
    device_id UUID NOT NULL REFERENCES devices(device_id),
    observed_ip INET NOT NULL,
    observed_mac MACADDR,
    mac_is_locally_administered BOOLEAN NOT NULL DEFAULT FALSE,
    source TEXT NOT NULL,
    confidence DOUBLE PRECISION NOT NULL,
    observed_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS enforcement_policies (
    policy_id TEXT PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES organizations(id),
    version INTEGER NOT NULL DEFAULT 1,
    action TEXT NOT NULL,
    target TEXT NOT NULL,
    approval_state TEXT NOT NULL DEFAULT 'pending',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS audit_events (
    id BIGSERIAL PRIMARY KEY,
    actor_uid TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT NOT NULL,
    outcome TEXT NOT NULL,
    status_code INTEGER NOT NULL,
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
