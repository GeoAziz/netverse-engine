import hashlib
import hmac
import ipaddress
import json
import os
import socket
import uuid
import psutil
import logging
import time
from datetime import datetime, timezone, timedelta
from typing import Dict, Any, Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field

from .auth import AuthUser, require_network_diagnose, require_network_observe
from api_gateway.rbac import Capability, capabilities_for
from schemas.observatory import ProbeProtocol, TraceRoute
from services.audit_logger import record_audit_event
from services.message_queue import message_queue

router = APIRouter()
logger = logging.getLogger(__name__)

MAX_CONCURRENT_TRACES = 3
MAX_TRACES_PER_MINUTE = 10
_DEFAULT_ALLOWED_NETWORKS = "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16"


class TraceCreateRequest(BaseModel):
    destination: str = Field(..., min_length=1, max_length=253)
    protocol: ProbeProtocol = "icmp"
    max_hops: int = Field(30, ge=1, le=64)
    timeout_ms: int = Field(2000, ge=500, le=5000)


def _allowed_networks():
    configured = os.getenv("OBS_ALLOWED_NETWORKS", _DEFAULT_ALLOWED_NETWORKS)
    try:
        return [
            ipaddress.ip_network(value.strip(), strict=False)
            for value in configured.split(",")
            if value.strip()
        ]
    except ValueError as exc:
        raise HTTPException(status_code=503, detail="Invalid OBS_ALLOWED_NETWORKS configuration") from exc


def _resolve_and_validate_destination(destination: str) -> str:
    """Resolve once and enforce the configured trace destination allowlist."""
    try:
        ip_obj = ipaddress.ip_address(destination)
    except ValueError:
        try:
            resolved = socket.getaddrinfo(
                destination, None, family=socket.AF_INET, type=socket.SOCK_STREAM
            )[0][4][0]
            ip_obj = ipaddress.ip_address(resolved)
        except Exception as exc:
            raise HTTPException(status_code=400, detail="Invalid destination") from exc

    networks = _allowed_networks()
    if ip_obj.version != 4:
        raise HTTPException(status_code=400, detail="Only IPv4 trace destinations are supported")
    if not any(ip_obj.version == network.version and ip_obj in network for network in networks):
        raise HTTPException(status_code=400, detail="Destination is outside the configured trace allowlist")
    if ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_multicast or ip_obj.is_unspecified:
        raise HTTPException(status_code=400, detail="Destination IP is in a blocked scope")
    return str(ip_obj)


def _sign_obs_command(command: Dict[str, Any]) -> Optional[str]:
    secret = os.getenv("OBS_COMMAND_SECRET_CURRENT", "")
    if not secret:
        return None
    canonical = json.dumps(command, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hmac.new(secret.encode("utf-8"), canonical, hashlib.sha256).hexdigest()


async def _load_traces() -> list[TraceRoute]:
    client = message_queue.redis_client
    if client is None:
        raise HTTPException(status_code=503, detail="Trace storage is unavailable")
    raw_values = await client.hvals("obs:traces")
    traces = []
    for raw in raw_values:
        try:
            traces.append(TraceRoute.model_validate_json(raw))
        except (ValueError, TypeError):
            continue
    return traces


def _signed_command(command: Dict[str, Any]) -> Dict[str, Any]:
    signature = _sign_obs_command(command)
    if not signature:
        raise HTTPException(status_code=503, detail="Observation command signing is not configured")
    return {**command, "signature": signature}


@router.post("/network/trace", status_code=202)
async def start_trace(
    req: TraceCreateRequest,
    current_user: AuthUser = Depends(require_network_diagnose),
):
    """Queue an authenticated trace for an allowlisted destination."""
    client = message_queue.redis_client
    if client is None:
        raise HTTPException(status_code=503, detail="Trace storage is unavailable")
    minute = int(time.time() // 60)
    try:
        request_count = await message_queue.increment_rate_limit(
            f"obs:trace_rate:{current_user.uid}:{minute}", 120
        )
    except Exception as exc:
        logger.exception("Unable to enforce trace rate limit")
        raise HTTPException(status_code=503, detail="Trace rate limiting is unavailable") from exc
    if request_count > MAX_TRACES_PER_MINUTE:
        raise HTTPException(status_code=429, detail="Trace rate limit exceeded")

    active_for_user = [
        trace for trace in await _load_traces()
        if trace.requested_by == current_user.uid and trace.status in ("queued", "running")
    ]
    if len(active_for_user) >= MAX_CONCURRENT_TRACES:
        raise HTTPException(status_code=429, detail=f"Max {MAX_CONCURRENT_TRACES} concurrent traces reached")

    resolved_ip = _resolve_and_validate_destination(req.destination)
    trace_id = str(uuid.uuid4())
    now = datetime.now(timezone.utc)
    trace = TraceRoute(
        trace_id=trace_id,
        destination=req.destination,
        resolved_ip=resolved_ip,
        protocol=req.protocol,
        status="queued",
        requested_by=current_user.uid,
        created_at=now.isoformat(),
    )
    command = _signed_command({
        "command_id": str(uuid.uuid4()),
        "action": "start_trace",
        "trace_id": trace_id,
        "resolved_ip": resolved_ip,
        "protocol": req.protocol,
        "max_hops": req.max_hops,
        "timeout_ms": req.timeout_ms,
        "requested_by": current_user.uid,
        "role": current_user.role,
        "issued_at": now.isoformat(),
        "expires_at": (now + timedelta(seconds=30)).isoformat(),
    })

    stream_id = await message_queue.persist_trace_command(
        trace_id, json.loads(trace.model_dump_json()), command
    )
    if stream_id is None:
        raise HTTPException(status_code=503, detail="Unable to queue trace command")

    record_audit_event(
        action="network.trace.start",
        actor_uid=current_user.uid,
        target=resolved_ip,
        outcome="queued",
        status_code=202,
        metadata={"trace_id": trace_id, "protocol": req.protocol},
    )
    return {"schema_version": "1.0", "trace_id": trace_id, "status": "queued", "resolved_ip": resolved_ip}


@router.get("/network/trace/{trace_id}", response_model=TraceRoute)
async def get_trace(trace_id: str, current_user: AuthUser = Depends(require_network_observe)):
    """Retrieve the persisted trace; only its owner or an admin may read it."""
    client = message_queue.redis_client
    if client is None:
        raise HTTPException(status_code=503, detail="Trace storage is unavailable")
    raw = await client.hget("obs:traces", trace_id)
    if raw is None:
        raise HTTPException(status_code=404, detail="Trace not found")
    try:
        trace = TraceRoute.model_validate_json(raw)
    except (ValueError, TypeError) as exc:
        raise HTTPException(status_code=500, detail="Stored trace is invalid") from exc
    if (
        trace.requested_by != current_user.uid
        and Capability.NETWORK_DIAGNOSTIC_MANAGE not in capabilities_for(current_user.role)
    ):
        raise HTTPException(status_code=403, detail="Not authorized to view another user's trace")
    return trace


@router.delete("/network/trace/{trace_id}")
async def cancel_trace(trace_id: str, current_user: AuthUser = Depends(require_network_diagnose)):
    """Persist cancellation and deliver a signed cancellation command."""
    client = message_queue.redis_client
    if client is None:
        raise HTTPException(status_code=503, detail="Trace storage is unavailable")
    raw = await client.hget("obs:traces", trace_id)
    if raw is None:
        raise HTTPException(status_code=404, detail="Trace not found")
    trace = TraceRoute.model_validate_json(raw)
    if (
        trace.requested_by != current_user.uid
        and Capability.NETWORK_DIAGNOSTIC_MANAGE not in capabilities_for(current_user.role)
    ):
        raise HTTPException(status_code=403, detail="Not authorized to cancel another user's trace")
    if trace.status in ("queued", "running"):
        command = _signed_command({
            "command_id": str(uuid.uuid4()),
            "action": "cancel_trace",
            "trace_id": trace_id,
            "issued_at": datetime.now(timezone.utc).isoformat(),
            "expires_at": (datetime.now(timezone.utc) + timedelta(seconds=30)).isoformat(),
        })
        trace.status = "cancelled"
        trace.completed_at = datetime.now(timezone.utc).isoformat()
        if await message_queue.persist_trace_command(
            trace_id, json.loads(trace.model_dump_json()), command
        ) is None:
            raise HTTPException(status_code=503, detail="Unable to queue cancellation")
    record_audit_event(
        action="network.trace.cancel",
        actor_uid=current_user.uid,
        target=trace.resolved_ip,
        outcome=trace.status,
        status_code=200,
        metadata={"trace_id": trace_id},
    )
    return {"schema_version": "1.0", "trace_id": trace_id, "status": trace.status}


def _evidence_id(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4()}"


def get_socket_observations() -> Dict[str, Any]:
    """Read live kernel socket state; never synthesize records."""
    now = datetime.now(timezone.utc).isoformat()
    observations = []
    privilege_state = "full" if hasattr(os, "geteuid") and os.geteuid() == 0 else "limited"
    unavailable = False
    try:
        connections = psutil.net_connections(kind="inet")
    except (psutil.AccessDenied, PermissionError):
        connections = []
        privilege_state = "limited"
    except Exception as exc:
        logger.warning("Socket observation unavailable: %s", exc)
        connections = []
        unavailable = True

    process_names = {}
    for conn in connections:
        pid = getattr(conn, "pid", None)
        process_name = process_names.get(pid)
        if pid is not None and process_name is None:
            try:
                process_name = psutil.Process(pid).name()
                process_names[pid] = process_name
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                process_name = None

        family_name = getattr(conn.family, "name", str(conn.family))
        family = "IPv4" if "INET" in str(family_name).upper() and getattr(conn.family, "value", None) == 2 else (
            "IPv6" if "INET6" in str(family_name).upper() or getattr(conn.family, "value", None) == 10 else "other"
        )
        type_name = getattr(conn.type, "name", str(conn.type))
        state = getattr(conn, "status", "UNKNOWN") or "UNKNOWN"
        socket_type = "TCP_LISTEN" if "STREAM" in str(type_name).upper() and state == "LISTEN" else (
            "TCP" if "STREAM" in str(type_name).upper() else (
                "UDP" if "DGRAM" in str(type_name).upper() else "other"
            )
        )
        local = getattr(conn, "laddr", None)
        remote = getattr(conn, "raddr", None)
        def address_parts(address):
            if address is None:
                return None, None
            if hasattr(address, "ip"):
                return getattr(address, "ip", None), getattr(address, "port", None)
            if isinstance(address, (tuple, list)):
                if len(address) >= 2:
                    return address[0], address[1]
                if address:
                    return address[0], None
            return str(address), None
        local_address, local_port = address_parts(local)
        remote_address, remote_port = address_parts(remote)
        observations.append({
            "schema_version": "1.0",
            "evidence_id": _evidence_id("sock"),
            "observed_at": now,
            "source": "kernel_net_connections",
            "family": family,
            "socket_type": socket_type,
            "local_address": local_address,
            "local_port": local_port,
            "remote_address": remote_address,
            "remote_port": remote_port,
            "state": state,
            "pid": pid,
            "process_name": process_name,
        })
    return {
        "schema_version": "1.0",
        "observed_at": now,
        "source": "kernel_net_connections",
        "privilege_state": "unavailable" if unavailable else privilege_state,
        "count": len(observations),
        "sockets": observations,
        "availability": "available" if observations else ("unavailable" if unavailable else "empty"),
    }


def get_process_observations(limit: int = 200) -> Dict[str, Any]:
    """Read live process metadata; no process control or execution."""
    now = datetime.now(timezone.utc).isoformat()
    observations = []
    root = hasattr(os, "geteuid") and os.geteuid() == 0
    for proc in psutil.process_iter(["pid", "name", "exe", "cmdline", "username", "status", "ppid"]):
        if len(observations) >= limit:
            break
        try:
            if isinstance(proc, dict):
                info = proc
                pid = info.get("pid")
            else:
                pid = getattr(proc, "pid", None)
                info = getattr(proc, "info", None)
                if info is None:
                    info = proc.as_dict(attrs=["pid", "name", "exe", "cmdline", "username", "status", "ppid"])
            cmdline = info.get("cmdline") or []
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue
        observations.append({
            "schema_version": "1.0",
            "evidence_id": _evidence_id("proc"),
            "observed_at": now,
            "source": "kernel_process_table",
            "pid": pid,
            "name": info.get("name") or "unknown",
            "exe": info.get("exe"),
            "cmdline": cmdline,
            "username": info.get("username"),
            "status": info.get("status"),
            "parent_pid": info.get("ppid"),
            "privilege_state": "full" if root else "limited",
        })
    return {
        "schema_version": "1.0",
        "observed_at": now,
        "source": "kernel_process_table",
        "privilege_state": "full" if root else "limited",
        "count": len(observations),
        "processes": observations,
        "availability": "available" if observations else "empty",
    }


def aggregate_flows(records: list[Dict[str, Any]]) -> Dict[str, Any]:
    """Aggregate packet/log records into bidirectional 5-tuple flow summaries."""
    now = datetime.now(timezone.utc).isoformat()
    buckets = {}
    for record in records:
        src = record.get("source_ip") or record.get("src_ip") or record.get("source")
        dst = record.get("dest_ip") or record.get("destination_ip") or record.get("dest")
        if not src or not dst:
            continue
        protocol = str(record.get("protocol") or "unknown").upper()
        sport = record.get("source_port")
        dport = record.get("dest_port")
        endpoints = sorted([
            (str(src), sport if sport is not None else 0),
            (str(dst), dport if dport is not None else 0),
        ])
        key = (endpoints[0][0], endpoints[1][0], protocol, endpoints[0][1], endpoints[1][1])
        timestamp = record.get("timestamp") or record.get("observed_at") or now
        length = int(record.get("length") or record.get("bytes") or 0)
        bucket = buckets.setdefault(key, {
            "packets": 0, "bytes": 0, "first_seen": timestamp, "last_seen": timestamp,
            "protocol_metadata": {"protocol": protocol},
        })
        bucket["packets"] += 1
        bucket["bytes"] += max(length, 0)
        bucket["first_seen"] = min(bucket["first_seen"], timestamp)
        bucket["last_seen"] = max(bucket["last_seen"], timestamp)
        for field in ("flags", "tcp_flags", "ttl", "icmp_type", "udp_length", "summary"):
            if record.get(field) is not None:
                bucket["protocol_metadata"][field] = record.get(field)

    flows = []
    for (src, dst, protocol, sport, dport), bucket in buckets.items():
        flows.append({
            "schema_version": "1.0",
            "evidence_id": _evidence_id("flow"),
            "observed_at": now,
            "source": "network_capture",
            "flow_key": {
                "source_ip": src,
                "destination_ip": dst,
                "protocol": protocol,
                "source_port": sport or None,
                "destination_port": dport or None,
            },
            **bucket,
        })
    return {
        "schema_version": "1.0",
        "observed_at": now,
        "source": "network_capture",
        "privilege_state": "full" if (hasattr(os, "geteuid") and os.geteuid() == 0) else "limited",
        "count": len(flows),
        "flows": flows,
        "availability": "available" if flows else "empty",
    }


async def get_flow_observations(limit: int = 500) -> Dict[str, Any]:
    records = []
    client = message_queue.redis_client
    if client is not None:
        raw = await client.hvals("obs:flows")
        for value in raw[:limit]:
            try:
                records.append(json.loads(value))
            except (TypeError, json.JSONDecodeError):
                continue
    return aggregate_flows(records)


@router.get("/network/sockets")
async def list_network_sockets(current_user: AuthUser = Depends(require_network_observe)):
    return get_socket_observations()


@router.get("/observability/sockets")
async def list_observability_sockets(current_user: AuthUser = Depends(require_network_observe)):
    return get_socket_observations()


@router.get("/network/processes")
async def list_network_processes(limit: int = Query(200, ge=1, le=1000), current_user: AuthUser = Depends(require_network_observe)):
    # FastAPI normally requires Query for primitive validation; accept Field default for compatibility.
    return get_process_observations(limit=int(limit))


@router.get("/observability/processes")
async def list_observability_processes(limit: int = Query(200, ge=1, le=1000), current_user: AuthUser = Depends(require_network_observe)):
    return get_process_observations(limit=int(limit))


@router.get("/network/flows")
async def list_network_flows(limit: int = Query(500, ge=1, le=5000), current_user: AuthUser = Depends(require_network_observe)):
    return await get_flow_observations(limit=int(limit))


@router.get("/observability/flows")
async def list_observability_flows(limit: int = Query(500, ge=1, le=5000), current_user: AuthUser = Depends(require_network_observe)):
    return await get_flow_observations(limit=int(limit))
