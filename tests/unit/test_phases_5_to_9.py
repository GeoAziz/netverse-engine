import sys
from pathlib import Path
from types import SimpleNamespace
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "netverse-obs"))
import advanced_obs
from advanced_obs import ebpf_capability_status
from services.sensor_ingestion import normalize_suricata_eve, normalize_zeek_notice, evaluate_corpus
from services.enforcement_executor import build_nft_command
from services.ai_secops import authorize_ai_tool
from services.bgp_rpki import tag_bgp_provenance


def test_ebpf_capability_status_degrades_gracefully():
    res = ebpf_capability_status()
    assert "ebpf_supported" in res
    assert res["status"] in {"available", "degraded_unavailable"}


def test_ebpf_status_reports_kernel_privilege_restriction(monkeypatch):
    monkeypatch.setattr(advanced_obs.shutil, "which", lambda _: "/usr/sbin/bpftool")
    monkeypatch.setattr(
        advanced_obs.subprocess,
        "run",
        lambda *args, **kwargs: SimpleNamespace(
            returncode=0,
            stdout="bpf() syscall restricted to privileged users (admin can change)",
            stderr="",
        ),
    )

    result = ebpf_capability_status()

    assert result["ebpf_supported"] is False
    assert result["status"] == "degraded_unavailable"
    assert "restricts the bpf() syscall" in result["reason"]


def test_sensor_normalization_and_corpus_metrics():
    eve = normalize_suricata_eve({"src_ip": "1.2.3.4", "dest_ip": "5.6.7.8", "alert": {"signature": "ET SCAN", "severity": 1}}, "t-1")
    assert eve["source"] == "suricata_eve" and eve["tenant_id"] == "t-1"
    zeek = normalize_zeek_notice({"id.orig_h": "1.2.3.4", "id.resp_h": "5.6.7.8", "note": "Scan::Port_Scan"}, "t-1")
    assert zeek["source"] == "zeek"
    metrics = evaluate_corpus(tp=90, fp=5, fn=10, tn=95)
    assert metrics["precision"] >= 0.85 and metrics["recall"] >= 0.80 and metrics["fp_rate"] <= 0.05


def test_nft_command_builder_and_allowlist():
    cmd = build_nft_command("block_ip", "203.0.113.10")
    assert cmd == [
        "nft", "add", "element", "inet", "netverse", "blocked_v4",
        "{", "203.0.113.10", "}",
    ]
    assert build_nft_command("unblock_ip", "2001:db8::1")[2:6] == [
        "element", "inet", "netverse", "blocked_v6",
    ]
    assert "over" in build_nft_command("rate_limit", "203.0.113.10")
    with pytest.raises(ValueError):
        build_nft_command("flush_all", "203.0.113.10")
    with pytest.raises(ValueError):
        build_nft_command("block_ip", "203.0.113.10", table="inet filter")


def test_ai_secops_blocks_prohibited_production_tools():
    assert authorize_ai_tool("NetworkAnalyst", "read_devices") is True
    with pytest.raises(PermissionError):
        authorize_ai_tool("MitigationAdvisor", "execute_nftables", is_isolated_lab=False)
    assert authorize_ai_tool("MitigationAdvisor", "run_threat_emulation", is_isolated_lab=True) is True
    with pytest.raises(PermissionError):
        authorize_ai_tool("Unknown", "run_threat_emulation", is_isolated_lab=True)
    with pytest.raises(PermissionError):
        authorize_ai_tool("MitigationAdvisor", "unlisted_tool", is_isolated_lab=True)


def test_bgp_rpki_provenance_not_direct_observation():
    rec = tag_bgp_provenance(13335, "1.1.1.0/24", "valid")
    assert rec["is_direct_observation"] is False
    assert rec["measurement_type"] == "public_routing_dataset"
