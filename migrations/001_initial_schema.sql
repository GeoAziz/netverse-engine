-- NV-S0-03: Canonical PostgreSQL Schema (Initial Baseline)
-- Separated from Firestore data migration.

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
    identity_provider TEXT NOT NULL DEFAULT 'firebase',
    status TEXT NOT NULL DEFAULT 'active',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS networks (
    id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES organizations(id),
    name TEXT NOT NULL,
    address_prefixes JSONB NOT NULL DEFAULT '[]',
    status TEXT NOT NULL DEFAULT 'active',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS agents (
    agent_id TEXT PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES organizations(id),
    network_id UUID NOT NULL REFERENCES networks(id),
    agent_type TEXT NOT NULL,
    certificate_identity TEXT,
    status TEXT NOT NULL DEFAULT 'offline',
    last_heartbeat TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS agent_revocations (
    agent_id TEXT PRIMARY KEY REFERENCES agents(agent_id),
    reason TEXT NOT NULL,
    revoked_by TEXT NOT NULL REFERENCES users(uid),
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
    id UUID PRIMARY KEY,
    device_id UUID NOT NULL REFERENCES devices(device_id),
    observed_ip INET NOT NULL,
    observed_mac MACADDR,
    mac_is_locally_administered BOOLEAN NOT NULL DEFAULT FALSE,
    source TEXT NOT NULL,
    confidence DOUBLE PRECISION NOT NULL,
    observed_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS incidents (
    id TEXT PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES organizations(id),
    title TEXT NOT NULL,
    severity TEXT NOT NULL,
    state TEXT NOT NULL DEFAULT 'new',
    assigned_to TEXT REFERENCES users(uid),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS investigations (
    id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES organizations(id),
    owner_uid TEXT NOT NULL REFERENCES users(uid),
    status TEXT NOT NULL DEFAULT 'open',
    entity_references JSONB NOT NULL DEFAULT '[]',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS enforcement_policies (
    policy_id TEXT PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES organizations(id),
    version INTEGER NOT NULL DEFAULT 1,
    target TEXT NOT NULL,
    action TEXT NOT NULL,
    approval_state TEXT NOT NULL DEFAULT 'pending',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS audit_events (
    id UUID PRIMARY KEY,
    actor_uid TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT NOT NULL,
    outcome TEXT NOT NULL,
    correlation_id TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
