"""AI SecOps specialist role registry & tool-scope guard (NV-P8-01)."""

SPECIALIST_TOOL_SCOPES: dict[str, set[str]] = {
    "NetworkAnalyst": {"read_devices", "read_routes", "read_interfaces"},
    "ThreatIntelAnalyst": {"read_indicators", "enrich_ioc"},
    "IncidentInvestigator": {"read_incidents", "read_observations", "correlate_events"},
    "ProtocolAnalyst": {"read_flows", "read_pcap_metadata"},
    "RiskAssessor": {"read_detections", "score_risk"},
    "MitigationAdvisor": {"read_policies", "propose_mitigation"},
}

PROHIBITED_PRODUCTION_TOOLS = {"execute_nftables", "run_threat_emulation", "modify_proxy"}
ISOLATED_LAB_TOOL_SCOPES: dict[str, set[str]] = {
    "ThreatIntelAnalyst": {"run_threat_emulation", "read_lab_events"},
    "IncidentInvestigator": {"read_lab_events", "read_lab_results"},
    "MitigationAdvisor": {"run_threat_emulation", "read_lab_events", "read_lab_results"},
}


def authorize_ai_tool(role: str, tool_name: str, is_isolated_lab: bool = False) -> bool:
    """Enforce role-specific production and isolated-lab tool scopes."""
    if tool_name in PROHIBITED_PRODUCTION_TOOLS and not is_isolated_lab:
        raise PermissionError(f"Tool '{tool_name}' is prohibited outside an isolated emulation lab")
    allowed = SPECIALIST_TOOL_SCOPES.get(role, set())
    if is_isolated_lab:
        allowed = allowed | ISOLATED_LAB_TOOL_SCOPES.get(role, set())
    if tool_name not in allowed:
        raise PermissionError(f"Role '{role}' is not permitted to invoke '{tool_name}'")
    return True
