# src/backend/services/network_capture.py

from scapy.all import AsyncSniffer, sniff, Packet, IP, TCP, UDP, ICMP, get_if_list
import asyncio
import json
import logging
from datetime import datetime, timezone
from typing import Dict, Any, Optional
from services.enrichment import DataEnrichmentService
from core.config import settings
from services.message_queue import message_queue
from services.database import influxdb_service

logger = logging.getLogger(__name__)

class NetworkCaptureService:
    """
    Enhanced network packet capture service with structured data processing.
    """
    
    def __init__(self):
        self.is_capturing = False
        self.packet_count = 0
        self.dropped_packets = 0
        self.enrichment_service = DataEnrichmentService()
        self._loop: Optional[asyncio.AbstractEventLoop] = None
        self._packet_queue: Optional[asyncio.Queue] = None
        self._consumer_task: Optional[asyncio.Task] = None
        self._sniffer: Optional[AsyncSniffer] = None
        
    def process_packet(self, packet: Packet) -> Optional[Dict[str, Any]]:
        """
        Parse a scapy packet into structured JSON format.
        
        Args:
            packet: Scapy packet object
            
        Returns:
            Dict containing parsed packet information or None if parsing fails
        """
        try:
            # Basic packet info
            packet_data = {
                "id": f"pkt-{self.packet_count}",
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "length": len(packet),
                "summary": packet.summary(),
                "protocol": "unknown",
                "source_ip": "unknown",
                "source_port": 0,
                "dest_ip": "unknown",
                "dest_port": 0,
                "flags": [],
            }

            # Extract IP layer information
            if packet.haslayer(IP):
                ip_layer = packet[IP]
                packet_data.update({
                    "source_ip": ip_layer.src,
                    "dest_ip": ip_layer.dst,
                    "ttl": ip_layer.ttl,
                    "protocol": ip_layer.proto
                })

                # Protocol-specific parsing
                if packet.haslayer(TCP):
                    tcp_layer = packet[TCP]
                    packet_data.update({
                        "protocol": "TCP",
                        "source_port": tcp_layer.sport,
                        "dest_port": tcp_layer.dport,
                        "sequence": tcp_layer.seq,
                        "acknowledgment": tcp_layer.ack,
                        "flags": self._parse_tcp_flags(tcp_layer.flags)
                    })

                elif packet.haslayer(UDP):
                    udp_layer = packet[UDP]
                    packet_data.update({
                        "protocol": "UDP",
                        "source_port": udp_layer.sport,
                        "dest_port": udp_layer.dport,
                        "udp_length": udp_layer.len
                    })

                elif packet.haslayer(ICMP):
                    icmp_layer = packet[ICMP]
                    packet_data.update({
                        "protocol": "ICMP",
                        "icmp_type": icmp_layer.type,
                        "icmp_code": icmp_layer.code
                    })

            # Add threat analysis hints
            packet_data["threat_indicators"] = self._analyze_threat_indicators(packet_data)

            self.packet_count += 1
            return packet_data

        except Exception as e:
            logger.error(f"Error processing packet: {e}")
            return None
    
    def _parse_tcp_flags(self, flags: int) -> list:
        """Parse TCP flags into readable format."""
        flag_names = []
        flag_map = {
            0x01: "FIN",
            0x02: "SYN", 
            0x04: "RST",
            0x08: "PSH",
            0x10: "ACK",
            0x20: "URG",
            0x40: "ECE",
            0x80: "CWR"
        }
        
        for flag_val, flag_name in flag_map.items():
            if flags & flag_val:
                flag_names.append(flag_name)
                
        return flag_names
    
    def _analyze_threat_indicators(self, packet_data: Dict[str, Any]) -> list:
        """
        Basic threat analysis of packet data.
        Returns list of potential threat indicators.
        """
        indicators = []
        
        # Port scanning detection
        common_ports = [21, 22, 23, 25, 53, 80, 110, 143, 443, 993, 995]
        if packet_data.get("dest_port") not in common_ports and packet_data.get("protocol") == "TCP":
            if "SYN" in packet_data.get("flags", []) and "ACK" not in packet_data.get("flags", []):
                indicators.append("potential_port_scan")
        
        # Suspicious protocols
        if packet_data.get("protocol") == "ICMP":
            indicators.append("icmp_traffic")
            
        # Large packet size
        if packet_data.get("length", 0) > 1500:
            indicators.append("large_packet")
            
        return indicators
    
    async def send_to_pipeline(self, packet_data: Dict[str, Any]):
        """
        Send processed packet data through the data pipeline.
        
        Args:
            packet_data: Parsed packet information
        """
        try:
            # Send to message queue for real-time streaming
            await message_queue.publish_packet_data("network_packets", packet_data)
            
            # Write directly to database for persistence
            # In production, this would be handled by a separate consumer service
            influxdb_service.write_network_log(packet_data)
            
        except Exception as e:
            logger.error(f"Error sending packet to pipeline: {e}")
    
    async def start_capture(self, interface: Optional[str] = None):
        """
        Start capturing network packets with enhanced error handling.
        
        Args:
            interface: Network interface to capture on (defaults to config setting)
        """
        if self.is_capturing:
            logger.warning("Packet capture is already running")
            return
            
        interface = interface or settings.NETWORK_INTERFACE

        logger.info(f"Starting packet capture on interface: {interface}")

        try:
            # Support comma-separated interfaces, "any", or single interface
            available_interfaces = get_if_list()
            requested = [iface.strip() for iface in interface.split(",") if iface.strip()]
            if requested == ["any"]:
                iface_arg: Any = "any"
            else:
                valid = [iface for iface in requested if iface in available_interfaces]
                if not valid:
                    logger.error(f"Interface(s) {requested} not found. Available: {available_interfaces}")
                    return
                iface_arg = valid[0] if len(valid) == 1 else valid
                
            self.is_capturing = True
            self.packet_count = 0
            self.dropped_packets = 0
            self._loop = asyncio.get_running_loop()
            self._packet_queue = asyncio.Queue(maxsize=1000)

            # Initialize message queue
            await message_queue.initialize()

            async def _consume_packets():
                while self.is_capturing or (self._packet_queue and not self._packet_queue.empty()):
                    try:
                        packet_data = await asyncio.wait_for(self._packet_queue.get(), timeout=0.5)
                    except asyncio.TimeoutError:
                        continue
                    try:
                        if self.enrichment_service.enabled:
                            src_ip = packet_data.get("source_ip")
                            dst_ip = packet_data.get("dest_ip")
                            if src_ip and src_ip != "unknown":
                                packet_data["source_ip_enrichment"] = await asyncio.to_thread(
                                    self.enrichment_service.enrich_ip, src_ip
                                )
                            if dst_ip and dst_ip != "unknown":
                                packet_data["dest_ip_enrichment"] = await asyncio.to_thread(
                                    self.enrichment_service.enrich_ip, dst_ip
                                )
                        await self.send_to_pipeline(packet_data)
                    finally:
                        self._packet_queue.task_done()

            self._consumer_task = asyncio.create_task(_consume_packets())

            def _enqueue_packet(packet_data: Dict[str, Any]):
                if not self._packet_queue:
                    return
                try:
                    self._packet_queue.put_nowait(packet_data)
                except asyncio.QueueFull:
                    self.dropped_packets += 1
                    if self.dropped_packets % 100 == 1:
                        logger.warning(f"Packet queue full; dropped {self.dropped_packets} packets.")

            def packet_handler(packet):
                """Synchronous packet handler for scapy."""
                if not self.is_capturing or not self._loop:
                    return
                packet_data = self.process_packet(packet)
                if packet_data:
                    self._loop.call_soon_threadsafe(_enqueue_packet, packet_data)

            self._sniffer = AsyncSniffer(
                iface=iface_arg,
                prn=packet_handler,
                store=0,
            )
            self._sniffer.start()
            while self.is_capturing and self._sniffer.running:
                await asyncio.sleep(0.2)
            
        except PermissionError:
            logger.error("Permission denied: Please run with root/administrator privileges")
            logger.error("Try: sudo python -m uvicorn main:app --host 0.0.0.0 --port 8000")
            
        except OSError as e:
            logger.error(f"Network interface error: {e}")
            logger.error("Check if the interface exists and is up")
            
        except Exception as e:
            logger.error(f"Unexpected error during packet capture: {e}")
            
        finally:
            self.is_capturing = False
            if self._sniffer and self._sniffer.running:
                try:
                    await asyncio.to_thread(self._sniffer.stop)
                except Exception:
                    pass
            self._sniffer = None
            if self._consumer_task:
                await self._consumer_task
                self._consumer_task = None
            logger.info("Packet capture stopped")
    
    def stop_capture(self):
        """Stop packet capture."""
        logger.info("Stopping packet capture...")
        self.is_capturing = False
        if self._sniffer and self._sniffer.running:
            try:
                self._sniffer.stop()
            except Exception:
                pass
    
    def get_capture_stats(self) -> Dict[str, Any]:
        """Get current capture statistics."""
        return {
            "is_capturing": self.is_capturing,
            "packet_count": self.packet_count,
            "interface": settings.NETWORK_INTERFACE
        }


# Global instance
network_capture = NetworkCaptureService()
