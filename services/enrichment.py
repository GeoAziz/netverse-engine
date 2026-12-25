import ipaddress
import logging
import os
import socket
import time
from typing import Any, Dict, Optional

import requests

logger = logging.getLogger(__name__)

REQUEST_TIMEOUT = 2.0
CACHE_TTL_SECONDS = 300


def _is_public_ip(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
        return not (
            addr.is_private
            or addr.is_loopback
            or addr.is_reserved
            or addr.is_link_local
            or addr.is_multicast
            or addr.is_unspecified
        )
    except ValueError:
        return False


class DataEnrichmentService:
    def __init__(
        self,
        geoip_api_url: Optional[str] = None,
        threat_feed_url: Optional[str] = None,
        virustotal_api_key: Optional[str] = None,
        abuseipdb_api_key: Optional[str] = None,
        enabled: Optional[bool] = None,
    ):
        self.geoip_api_url = geoip_api_url or "https://ipinfo.io/"
        self.threat_feed_url = threat_feed_url
        self.virustotal_api_key = virustotal_api_key
        self.abuseipdb_api_key = abuseipdb_api_key
        if enabled is None:
            self.enabled = os.getenv("ENRICHMENT_ENABLED", "false").lower() == "true"
        else:
            self.enabled = enabled
        self._cache: Dict[str, tuple[float, Dict[str, Any]]] = {}

    def enrich_ip(self, ip: str) -> Dict[str, Any]:
        if not self.enabled or not _is_public_ip(ip):
            return {}

        now = time.monotonic()
        cached = self._cache.get(ip)
        if cached and (now - cached[0]) < CACHE_TTL_SECONDS:
            return cached[1]

        enrichment: Dict[str, Any] = {}

        # GeoIP + ASN/Org Lookup (single call)
        try:
            resp = requests.get(f"{self.geoip_api_url}{ip}/json", timeout=REQUEST_TIMEOUT)
            if resp.status_code == 200:
                data = resp.json()
                enrichment["geoip"] = {
                    "country": data.get("country"),
                    "region": data.get("region"),
                    "city": data.get("city"),
                    "org": data.get("org"),
                    "asn": data.get("asn"),
                }
                if data.get("org"):
                    enrichment["asn_org"] = data.get("org")
        except Exception as e:
            enrichment["geoip_error"] = str(e)

        # Threat Intelligence Lookup (custom feed)
        if self.threat_feed_url:
            try:
                resp = requests.get(f"{self.threat_feed_url}?ip={ip}", timeout=REQUEST_TIMEOUT)
                if resp.status_code == 200:
                    enrichment["threat"] = resp.json()
            except Exception as e:
                enrichment["threat_error"] = str(e)

        # VirusTotal IP Reputation
        if self.virustotal_api_key:
            try:
                vt_headers = {"x-apikey": self.virustotal_api_key}
                vt_resp = requests.get(
                    f"https://www.virustotal.com/api/v3/ip_addresses/{ip}",
                    headers=vt_headers,
                    timeout=REQUEST_TIMEOUT,
                )
                if vt_resp.status_code == 200:
                    enrichment["virustotal"] = vt_resp.json()
            except Exception as e:
                enrichment["virustotal_error"] = str(e)

        # AbuseIPDB Reputation
        if self.abuseipdb_api_key:
            try:
                abuse_headers = {"Key": self.abuseipdb_api_key, "Accept": "application/json"}
                abuse_resp = requests.get(
                    f"https://api.abuseipdb.com/api/v2/check?ipAddress={ip}",
                    headers=abuse_headers,
                    timeout=REQUEST_TIMEOUT,
                )
                if abuse_resp.status_code == 200:
                    enrichment["abuseipdb"] = abuse_resp.json()
            except Exception as e:
                enrichment["abuseipdb_error"] = str(e)

        # Passive DNS/Reverse DNS
        try:
            hostname = socket.gethostbyaddr(ip)[0]
            enrichment["reverse_dns"] = hostname
        except Exception as e:
            enrichment["reverse_dns_error"] = str(e)

        # TOR Exit Node Detection
        try:
            tor_resp = requests.get(
                f"https://check.torproject.org/torbulkexitlist?ip={ip}",
                timeout=REQUEST_TIMEOUT,
            )
            enrichment["tor_exit_node"] = ip in tor_resp.text
        except Exception as e:
            enrichment["tor_error"] = str(e)

        self._cache[ip] = (now, enrichment)
        return enrichment
