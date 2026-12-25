"""Authoritative RBAC capability registry for the NetVerse API.

Roles are identities; they are not inherited from one another.  Endpoint
authorization must depend on a capability from this module rather than on a
role hierarchy.
"""

from enum import StrEnum
from typing import Final, FrozenSet, Mapping


class Role(StrEnum):
    ADMIN = "admin"
    SECURITY_ANALYST = "analyst"
    NETWORK_ADMINISTRATOR = "network_admin"
    NETWORK_ANALYST = "network_analyst"
    RESPONDER = "responder"
    VIEWER = "viewer"


class Capability(StrEnum):
    ACCOUNT_READ = "account:read"
    PLATFORM_GOVERN = "platform:govern"
    PLATFORM_IDENTITY_MANAGE = "platform:identity:manage"
    PLATFORM_POLICY_MANAGE = "platform:policy:manage"
    ORG_MEMBERSHIP_MANAGE = "organization:membership:manage"
    ORG_CONFIG_MANAGE = "organization:configuration:manage"
    AUDIT_READ = "audit:read"

    # Network operations
    NETWORK_READ = "network:read"
    NETWORK_OBSERVE = "network:observe"
    NETWORK_TELEMETRY_READ = "network:telemetry:read"
    NETWORK_CAPTURE_READ = "network:capture:read"
    NETWORK_CAPTURE_OPERATE = "network:capture:operate"
    NETWORK_SENSOR_OPERATE = "network:sensor:operate"
    NETWORK_DEVICE_READ = "network:device:read"
    NETWORK_DEVICE_DIAGNOSE = "network:device:diagnose"
    NETWORK_DIAGNOSE = "network:diagnose"
    NETWORK_DIAGNOSTIC_MANAGE = "network:diagnostic:manage"
    NETWORK_DEVICE_OPERATE = "network:device:operate"
    NETWORK_DEVICE_MODIFY = "network:device:modify"
    NETWORK_TOPOLOGY_READ = "network:topology:read"
    NETWORK_AGENT_MANAGE = "network:agent:manage"

    # Network intelligence & analysis
    ANALYSIS_OBSERVATION_READ = "analysis:observation:read"
    ANALYSIS_ANOMALY_READ = "analysis:anomaly:read"
    ANALYSIS_ALERT_READ = "analysis:alert:read"
    ANALYSIS_INVESTIGATION_READ = "analysis:investigation:read"
    ANALYSIS_INVESTIGATION_CREATE = "analysis:investigation:create"
    ANALYSIS_INVESTIGATION_MODIFY = "analysis:investigation:modify"
    ANALYSIS_CORRELATION_READ = "analysis:correlation:read"
    ANALYSIS_EVIDENCE_READ = "analysis:evidence:read"
    ANALYSIS_EVIDENCE_CONTRIBUTE = "analysis:evidence:contribute"
    ANALYSIS_REPORT_CREATE = "analysis:report:create"

    # Incident management
    INCIDENT_READ = "incident:read"
    INCIDENT_CANDIDATE_CREATE = "incident:candidate:create"
    INCIDENT_DECLARE = "incident:declare"
    INCIDENT_ASSIGN = "incident:assign"
    INCIDENT_RESPOND = "incident:respond"
    INCIDENT_COMMUNICATE = "incident:communicate"
    INCIDENT_RESOLVE = "incident:resolve"
    INCIDENT_CLOSE = "incident:close"
    INCIDENT_REVIEW = "incident:review"

    # Security & enforcement
    SECURITY_OBSERVE = "security:observe"
    SECURITY_OPERATE = "security:operate"
    ENFORCEMENT_PROPOSE = "enforcement:propose"
    ENFORCEMENT_READ = "enforcement:read"
    ENFORCEMENT_APPROVE = "enforcement:approve"
    ENFORCEMENT_POLICY_MANAGE = "enforcement:policy:manage"
    ENFORCEMENT_ROLLBACK = "enforcement:rollback"
    PROXY_OPERATE = "proxy:operate"
    DEVICE_CONTROL = "device:control"
    AI_ANALYZE = "ai:analyze"
    THREAT_INTEL_MANAGE = "threat-intel:manage"
    THREAT_INTEL_MATCH = "threat-intel:match"
    SIEM_FORWARD = "siem:forward"


# Explicit grants only.  Do not derive one role's grants from another role.
ROLE_CAPABILITIES: Final[Mapping[Role, FrozenSet[Capability]]] = {
    Role.ADMIN: frozenset(Capability),
    Role.SECURITY_ANALYST: frozenset({
        Capability.ACCOUNT_READ, Capability.NETWORK_OBSERVE,
        Capability.NETWORK_DIAGNOSE, Capability.SECURITY_OBSERVE,
        Capability.SECURITY_OPERATE, Capability.ENFORCEMENT_PROPOSE,
        Capability.ENFORCEMENT_READ, Capability.AI_ANALYZE,
        Capability.THREAT_INTEL_MATCH, Capability.SIEM_FORWARD,
        Capability.INCIDENT_READ, Capability.INCIDENT_CANDIDATE_CREATE,
        Capability.INCIDENT_DECLARE, Capability.INCIDENT_RESPOND,
    }),
    Role.NETWORK_ADMINISTRATOR: frozenset({
        Capability.ACCOUNT_READ, Capability.AUDIT_READ,
        Capability.NETWORK_READ, Capability.NETWORK_OBSERVE,
        Capability.NETWORK_TELEMETRY_READ, Capability.NETWORK_CAPTURE_READ,
        Capability.NETWORK_CAPTURE_OPERATE, Capability.NETWORK_SENSOR_OPERATE,
        Capability.NETWORK_DEVICE_READ, Capability.NETWORK_DEVICE_DIAGNOSE,
        Capability.NETWORK_DIAGNOSE, Capability.NETWORK_DIAGNOSTIC_MANAGE,
        Capability.NETWORK_DEVICE_OPERATE, Capability.NETWORK_DEVICE_MODIFY,
        Capability.NETWORK_TOPOLOGY_READ, Capability.NETWORK_AGENT_MANAGE,
        Capability.INCIDENT_READ, Capability.INCIDENT_DECLARE,
        Capability.INCIDENT_RESPOND, Capability.INCIDENT_RESOLVE,
    }),
    Role.NETWORK_ANALYST: frozenset({
        Capability.ACCOUNT_READ,
        Capability.NETWORK_READ, Capability.NETWORK_OBSERVE,
        Capability.NETWORK_TELEMETRY_READ, Capability.NETWORK_DEVICE_READ,
        Capability.NETWORK_DEVICE_DIAGNOSE, Capability.NETWORK_DIAGNOSE,
        Capability.NETWORK_TOPOLOGY_READ,
        Capability.ANALYSIS_OBSERVATION_READ, Capability.ANALYSIS_ANOMALY_READ,
        Capability.ANALYSIS_ALERT_READ, Capability.ANALYSIS_INVESTIGATION_READ,
        Capability.ANALYSIS_INVESTIGATION_CREATE, Capability.ANALYSIS_INVESTIGATION_MODIFY,
        Capability.ANALYSIS_CORRELATION_READ, Capability.ANALYSIS_EVIDENCE_READ,
        Capability.ANALYSIS_EVIDENCE_CONTRIBUTE, Capability.ANALYSIS_REPORT_CREATE,
        Capability.INCIDENT_READ, Capability.INCIDENT_CANDIDATE_CREATE,
        Capability.INCIDENT_DECLARE, Capability.INCIDENT_REVIEW,
    }),
    Role.RESPONDER: frozenset({
        Capability.ACCOUNT_READ,
        Capability.NETWORK_OBSERVE,
        Capability.SECURITY_OBSERVE,
        Capability.ENFORCEMENT_READ,
        Capability.ENFORCEMENT_PROPOSE,
        Capability.INCIDENT_READ,
        Capability.INCIDENT_CANDIDATE_CREATE,
        Capability.INCIDENT_DECLARE,
        Capability.INCIDENT_ASSIGN,
        Capability.INCIDENT_RESPOND,
        Capability.INCIDENT_COMMUNICATE,
        Capability.INCIDENT_RESOLVE,
        Capability.INCIDENT_CLOSE,
        Capability.INCIDENT_REVIEW,
    }),
    Role.VIEWER: frozenset({
        Capability.ACCOUNT_READ, Capability.NETWORK_OBSERVE,
        Capability.SECURITY_OBSERVE, Capability.AI_ANALYZE,
    }),
}


def capabilities_for(role: str) -> FrozenSet[Capability]:
    """Return the grants for a recognized role, or no grants for unknown roles."""
    try:
        return ROLE_CAPABILITIES[Role(role)]
    except ValueError:
        return frozenset()
