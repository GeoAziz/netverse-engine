import hashlib
from services.northstar_db import is_db_configured, execute_sql, query_all


def seed_platform_admin_db() -> dict:
    """Create and seed Platform Admin tables in PostgreSQL when DATABASE_URL is configured."""
    if not is_db_configured():
        return {"db_configured": False, "seeded": False, "reason": "DATABASE_URL not set; using in-memory store"}

    execute_sql("""
        CREATE TABLE IF NOT EXISTS nv_platform_tenants (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            tier TEXT NOT NULL,
            region TEXT NOT NULL,
            status TEXT NOT NULL,
            monthly_spend INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS nv_platform_jit (
            request_id TEXT PRIMARY KEY,
            actor TEXT NOT NULL,
            scope TEXT NOT NULL,
            ttl TEXT NOT NULL,
            status TEXT NOT NULL,
            ticket_ref TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS nv_platform_slos (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            target_pct REAL NOT NULL,
            actual_pct REAL NOT NULL,
            p95_ms INTEGER NOT NULL,
            error_budget_pct INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS nv_platform_finops (
            id TEXT PRIMARY KEY,
            title TEXT NOT NULL,
            region TEXT NOT NULL,
            savings INTEGER NOT NULL,
            carbon_saved TEXT NOT NULL,
            status TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS nv_platform_audit_chain (
            seq INTEGER PRIMARY KEY,
            action TEXT NOT NULL,
            actor TEXT NOT NULL,
            target TEXT NOT NULL,
            prev_hash TEXT NOT NULL,
            hash TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS nv_platform_journeys (
            id TEXT PRIMARY KEY,
            title TEXT NOT NULL,
            status TEXT NOT NULL,
            evidence_count INTEGER NOT NULL
        );
    """)

    execute_sql("""
        INSERT INTO nv_platform_tenants (id, name, tier, region, status, monthly_spend)
        VALUES
          ('TNT-ACME', 'Acme Global Networks', 'Enterprise', 'AF-EAST', 'active', 48000),
          ('TNT-NOVA', 'Nova FinTech Corp', 'Strategic', 'EU-CENTRAL', 'active', 72500),
          ('TNT-KAI', 'Kairos Logistics', 'Standard', 'AP-SOUTH', 'provisioning', 19200)
        ON CONFLICT (id) DO NOTHING;
    """)

    execute_sql("""
        INSERT INTO nv_platform_jit (request_id, actor, scope, ttl, status, ticket_ref)
        VALUES
          ('JIT-801', 'E. Vance', 'TNT-ACME / BGP Policy', '45m', 'active', 'CHG-4091'),
          ('JIT-802', 'K. Mensah', 'HSM Key Rotation', '30m', 'pending', 'CHG-4095')
        ON CONFLICT (request_id) DO NOTHING;
    """)

    execute_sql("""
        INSERT INTO nv_platform_slos (id, name, target_pct, actual_pct, p95_ms, error_budget_pct)
        VALUES
          ('SVC-PAY', 'Global Settlement API', 99.95, 99.82, 142, 28),
          ('SVC-TEL', 'Telemetry Stream Ingest', 99.90, 99.94, 38, 84)
        ON CONFLICT (id) DO NOTHING;
    """)

    execute_sql("""
        INSERT INTO nv_platform_finops (id, title, region, savings, carbon_saved, status)
        VALUES
          ('FIN-01', 'Right-size idle EU-CENTRAL standby nodes', 'EU-CENTRAL', 4200, '1.4 tCO2', 'Pending'),
          ('FIN-02', 'Commit 100G cross-connect 1yr reserved', 'AF-EAST', 6800, '2.1 tCO2', 'Applied')
        ON CONFLICT (id) DO NOTHING;
    """)

    h1 = hashlib.sha256(b"1:TENANT_PROVISIONED:TNT-ACME").hexdigest()[:16]
    h2 = hashlib.sha256(b"2:JIT_GRANTED:JIT-801").hexdigest()[:16]
    execute_sql(
        """
        INSERT INTO nv_platform_audit_chain (seq, action, actor, target, prev_hash, hash)
        VALUES
          (1, 'TENANT_PROVISIONED', 'Platform Admin', 'TNT-ACME', '0000000000000000', %s),
          (2, 'JIT_GRANTED', 'E. Vance', 'JIT-801', %s, %s)
        ON CONFLICT (seq) DO NOTHING;
        """,
        (h1, h1, h2),
    )

    execute_sql("""
        INSERT INTO nv_platform_journeys (id, title, status, evidence_count)
        VALUES
          ('J01', 'Tenant Onboarding & Policy Gate', 'Verified', 4),
          ('J02', 'JIT Privileged Access & Revocation', 'Completed', 3),
          ('J03', 'Break-Glass Emergency & Retro Review', 'In Progress', 1),
          ('J04', 'SHA-256 Audit Chain Tamper Detection', 'Verified', 2)
        ON CONFLICT (id) DO NOTHING;
    """)

    counts = {
        "tenants": len(query_all("SELECT id FROM nv_platform_tenants")),
        "jit": len(query_all("SELECT request_id FROM nv_platform_jit")),
        "slos": len(query_all("SELECT id FROM nv_platform_slos")),
        "finops": len(query_all("SELECT id FROM nv_platform_finops")),
        "audit_chain": len(query_all("SELECT seq FROM nv_platform_audit_chain")),
        "journeys": len(query_all("SELECT id FROM nv_platform_journeys")),
    }
    return {"db_configured": True, "seeded": True, "counts": counts}
