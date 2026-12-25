from types import SimpleNamespace
from api_gateway.endpoints.operations import _SENSORS, _DEVICES, _AUDIT
from api_gateway.endpoints.incidents_v2 import _INCIDENTS
from api_gateway.endpoints.analysis import _INVESTIGATIONS, _CORRELATIONS, _REPORTS
from services.northstar_db import is_db_configured, execute_sql


def seed_northstar_default_org(org_id: str = "default") -> None:
    """Populate PostgreSQL (if configured) and in-memory operational stores for dev/demo."""
    if is_db_configured():
        try:
            execute_sql(
                """
                INSERT INTO nv_sites (id, org_id, code, name, region, lat, lon, status, loss_pct, sensors_count)
                VALUES
                  ('site-nbo', %s, 'NBO-01', 'Nairobi Regional Hub', 'Africa East', -1.29, 36.82, 'degraded', '4.8%', 4),
                  ('site-fra', %s, 'FRA-01', 'Frankfurt Core', 'EU Central', 50.11, 8.68, 'healthy', '0.01%', 8),
                  ('site-sin', %s, 'SIN-01', 'Singapore Edge', 'APAC South', 1.35, 103.82, 'healthy', '0.02%', 6)
                ON CONFLICT (id) DO NOTHING
                """,
                (org_id, org_id, org_id),
            )
            execute_sql(
                """
                INSERT INTO nv_devices (id, org_id, site_id, hostname, ip_address, role, status)
                VALUES
                  ('nbo-core-rtr-01', %s, 'site-nbo', 'nbo-core-rtr-01', '10.42.1.1', 'core', 'degraded'),
                  ('fra-core-rtr-01', %s, 'site-fra', 'fra-core-rtr-01', '10.10.1.1', 'core', 'online'),
                  ('sin-edge-gw-01', %s, 'site-sin', 'sin-edge-gw-01', '10.20.1.1', 'edge', 'online')
                ON CONFLICT (id) DO NOTHING
                """,
                (org_id, org_id, org_id),
            )
            execute_sql(
                """
                INSERT INTO nv_sensors (id, org_id, site_id, name, status)
                VALUES
                  ('agt-nbo-01', %s, 'site-nbo', 'agt-nbo-01', 'offline'),
                  ('agt-fra-01', %s, 'site-fra', 'agt-fra-01', 'online'),
                  ('agt-sin-01', %s, 'site-sin', 'agt-sin-01', 'online')
                ON CONFLICT (id) DO NOTHING
                """,
                (org_id, org_id, org_id),
            )
            execute_sql(
                """
                INSERT INTO nv_links (id, org_id, source_site_id, target_site_id, status, latency_ms)
                VALUES
                  ('lnk-fra-nbo', %s, 'site-fra', 'site-nbo', 'degraded', 142.0),
                  ('lnk-sin-nbo', %s, 'site-sin', 'site-nbo', 'healthy', 68.0),
                  ('lnk-fra-sin', %s, 'site-fra', 'site-sin', 'healthy', 115.0)
                ON CONFLICT (id) DO NOTHING
                """,
                (org_id, org_id, org_id),
            )
            execute_sql(
                """
                INSERT INTO nv_incidents (id, org_id, site_id, title, severity, status, summary)
                VALUES
                  ('INC-2026-4091', %s, 'site-nbo', 'FRA-01 ⇄ NBO-01 Packet Loss & BGP Flaps', 'critical', 'investigating', 'Primary link FRA-01 ⇄ NBO-01 measuring 4.8%% packet loss and 14 BGP flaps in 30m; agt-nbo-01 heartbeat blind.'),
                  ('INC-2026-4088', %s, 'site-nbo', 'Config Drift Detected on nbo-core-rtr-01', 'high', 'open', 'Unapproved BGP hold-timer drift (cfg-nbo-bgp-04) detected 62m ago.')
                ON CONFLICT (id) DO NOTHING
                """,
                (org_id, org_id),
            )
            execute_sql(
                """
                INSERT INTO nv_config_drifts (id, org_id, site_id, target, policy, status, diff_text)
                VALUES
                  ('cfg-nbo-bgp-04', %s, 'site-nbo', 'nbo-core-rtr-01', 'BGP Peer Hold-Timer', 'drift_detected', '- timers bgp 30 90\n+ timers bgp 10 30'),
                  ('cfg-global-tls-09', %s, 'all', 'global-edge-gw', 'TLS 1.3 Cipher Suite', 'compliant', '')
                ON CONFLICT (id) DO NOTHING
                """,
                (org_id, org_id),
            )
            execute_sql(
                """
                INSERT INTO nv_audit_logs (id, org_id, category, action, actor, target_id)
                VALUES
                  ('aud-01', %s, 'config', 'Config drift cfg-nbo-bgp-04 detected', 'policy-engine', 'cfg-nbo-bgp-04'),
                  ('aud-02', %s, 'incident', 'Incident INC-2026-4091 declared', 'admin@netverse.io', 'INC-2026-4091'),
                  ('aud-03', %s, 'sensor', 'Sensor agt-nbo-01 heartbeat missed', 'sensor-watchdog', 'agt-nbo-01')
                ON CONFLICT (id) DO NOTHING
                """,
                (org_id, org_id, org_id),
            )
        except Exception:
            pass
    if not _DEVICES.get(org_id):
        _DEVICES[org_id] = [
            SimpleNamespace(id="nbo-core-rtr-01", hostname="nbo-core-rtr-01", ip_address="10.42.1.1", site_id="site-nbo", status="degraded", role="core"),
            SimpleNamespace(id="fra-core-rtr-01", hostname="fra-core-rtr-01", ip_address="10.10.1.1", site_id="site-fra", status="online", role="core"),
            SimpleNamespace(id="sin-edge-gw-01", hostname="sin-edge-gw-01", ip_address="10.20.1.1", site_id="site-sin", status="online", role="edge"),
        ]

    if not _SENSORS.get(org_id):
        _SENSORS[org_id] = [
            SimpleNamespace(id="agt-nbo-01", name="agt-nbo-01", site_id="site-nbo", status="offline"),
            SimpleNamespace(id="agt-fra-01", name="agt-fra-01", site_id="site-fra", status="online"),
            SimpleNamespace(id="agt-sin-01", name="agt-sin-01", site_id="site-sin", status="online"),
        ]

    if not _INCIDENTS.get(org_id):
        _INCIDENTS[org_id] = [
            SimpleNamespace(
                id="INC-2026-4091",
                title="FRA-01 ⇄ NBO-01 Packet Loss & BGP Flaps",
                severity="critical",
                status="investigating",
                summary="Primary link FRA-01 ⇄ NBO-01 measuring 4.8% packet loss and 14 BGP flaps in 30m; agt-nbo-01 heartbeat blind.",
            ),
            SimpleNamespace(
                id="INC-2026-4088",
                title="Config Drift Detected on nbo-core-rtr-01",
                severity="high",
                status="open",
                summary="Unapproved BGP hold-timer drift (cfg-nbo-bgp-04) detected 62m ago.",
            ),
        ]

    if not _AUDIT.get(org_id):
        _AUDIT[org_id] = [
            SimpleNamespace(id="aud-01", action="Config drift cfg-nbo-bgp-04 detected", actor="policy-engine", category="config", timestamp="2026-12-23T09:50:00Z"),
            SimpleNamespace(id="aud-02", action="Incident INC-2026-4091 declared", actor="admin@netverse.io", category="incident", timestamp="2026-12-23T10:02:00Z"),
            SimpleNamespace(id="aud-03", action="Sensor agt-nbo-01 heartbeat missed", actor="sensor-watchdog", category="sensor", timestamp="2026-12-23T10:05:00Z"),
        ]

    if not _INVESTIGATIONS.get(org_id):
        _INVESTIGATIONS[org_id] = [
            SimpleNamespace(id="INV-2026-041", org_id=org_id, title="FRA-01 ⇄ NBO-01 Anomaly & Config Drift", status="OPEN", created_by="analyst@netverse.io"),
            SimpleNamespace(id="INV-2026-039", org_id=org_id, title="SIN-01 TLS Handshake Latency", status="IN_PROGRESS", created_by="analyst@netverse.io"),
        ]

    if not _CORRELATIONS.get(org_id):
        _CORRELATIONS[org_id] = [
            SimpleNamespace(id="corr-1", org_id=org_id, title="cfg-nbo-bgp-04 → SIG-901 → INC-2026-4091", confidence=0.94, related_entities=["cfg-nbo-bgp-04", "SIG-901", "INC-2026-4091"]),
        ]

    if not _REPORTS.get(org_id):
        _REPORTS[org_id] = [
            {"id": "RPT-2026-14", "org_id": org_id, "title": "Executive Intelligence Brief · NBO-01 Corridor", "created_by": "analyst@netverse.io"},
        ]
