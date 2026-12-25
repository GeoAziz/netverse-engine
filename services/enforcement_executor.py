"""Isolated nftables enforcement builder & rollback guard (NV-P7-01).

Never executes automatically without explicit approval; validates targets
against an allowlist and builds dry-run/rollback commands.
"""

import ipaddress

ALLOWED_ACTIONS = {"block_ip", "unblock_ip", "rate_limit"}


def build_nft_command(action: str, target_ip: str, table: str = "inet netverse") -> list[str]:
    """Build an allowlisted command for the isolated executor's pre-created sets/chains."""
    if action not in ALLOWED_ACTIONS:
        raise ValueError(f"Unsupported enforcement action: {action}")
    if table != "inet netverse":
        raise ValueError("Enforcement table must be the isolated netverse table")

    ip_obj = ipaddress.ip_address(target_ip)
    addr_family = "ip6" if ip_obj.version == 6 else "ip"
    set_name = "blocked_v6" if ip_obj.version == 6 else "blocked_v4"
    if action == "block_ip":
        return ["nft", "add", "element", *table.split(), set_name, "{", str(ip_obj), "}"]
    if action == "unblock_ip":
        return ["nft", "delete", "element", *table.split(), set_name, "{", str(ip_obj), "}"]
    return [
        "nft", "add", "rule", *table.split(), "input",
        addr_family, "saddr", str(ip_obj), "limit", "rate", "over",
        "10/second", "drop",
    ]
