# src/backend/services/database.py

from influxdb_client import InfluxDBClient, Point, WritePrecision
from influxdb_client.client.write_api import WriteOptions
from datetime import datetime, timezone
from typing import List, Dict, Any, Optional
import json
import logging
from core.config import settings

logger = logging.getLogger(__name__)

class InfluxDBService:
    """
    Service for handling InfluxDB operations for network log data.
    """
    
    def __init__(self):
        self.client = None
        self.write_api = None
        self.query_api = None
        self.initialize_client()
    
    def initialize_client(self):
        """Initialize InfluxDB client connection."""
        try:
            self.client = InfluxDBClient(
                url=settings.INFLUXDB_URL,
                token=settings.INFLUXDB_TOKEN,
                org=settings.INFLUXDB_ORG
            )
            self.write_api = self.client.write_api(
                write_options=WriteOptions(batch_size=500, flush_interval=1000)
            )
            self.query_api = self.client.query_api()
            logger.info("InfluxDB client initialized successfully")
        except Exception as e:
            logger.error(f"Failed to initialize InfluxDB client: {e}")
            self.client = None
    
    def write_network_log(self, log_data: Dict[str, Any]) -> bool:
        """
        Write a network log entry to InfluxDB.
        
        Args:
            log_data: Dictionary containing packet information
            
        Returns:
            bool: True if successful, False otherwise
        """
        if not self.client or not self.write_api:
            logger.error("InfluxDB client not initialized")
            return False
            
        try:
            point = (
                Point("network_traffic")
                .tag("protocol", log_data.get("protocol", "unknown"))
                .field("source_ip", log_data.get("source_ip", "unknown"))
                .field("dest_ip", log_data.get("dest_ip", "unknown"))
                .field("source_port", log_data.get("source_port", 0))
                .field("dest_port", log_data.get("dest_port", 0))
                .field("length", log_data.get("length", 0))
                .field("summary", log_data.get("summary", ""))
                .time(datetime.fromisoformat(log_data.get("timestamp")), WritePrecision.MS)
            )
            
            self.write_api.write(
                bucket=settings.INFLUXDB_BUCKET,
                org=settings.INFLUXDB_ORG,
                record=point
            )
            return True
            
        except Exception as e:
            logger.error(f"Failed to write to InfluxDB: {e}")
            return False
    
    def query_network_logs(
        self, 
        limit: int = 100, 
        start_time: Optional[str] = None,
        end_time: Optional[str] = None,
        protocol_filter: Optional[str] = None,
        offset: int = 0,
    ) -> List[Dict[str, Any]]:
        """
        Query network logs from InfluxDB.
        
        Args:
            limit: Maximum number of records to return
            start_time: Start time in RFC3339 format
            end_time: End time in RFC3339 format
            protocol_filter: Filter by protocol (TCP, UDP, etc.)
            
        Returns:
            List of log entries
        """
        if not self.client or not self.query_api:
            logger.error("InfluxDB client not initialized")
            raise RuntimeError("InfluxDB is unavailable")
            
        try:
            if not 1 <= limit <= 10000 or not 0 <= offset <= 10000:
                raise ValueError("Invalid InfluxDB query bounds")
            allowed_protocols = {"TCP", "UDP", "ICMP", "UNKNOWN"}
            if protocol_filter and protocol_filter.upper() not in allowed_protocols:
                raise ValueError("Unsupported protocol filter")

            def flux_time(value: str) -> str:
                parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
                if parsed.tzinfo is None:
                    raise ValueError("Timestamp must include a timezone")
                return parsed.astimezone(timezone.utc).isoformat()

            # Build the Flux query
            time_range = ""
            if start_time and end_time:
                time_range = (
                    f'|> range(start: time(v: "{flux_time(start_time)}"), '
                    f'stop: time(v: "{flux_time(end_time)}"))'
                )
            elif start_time:
                time_range = f'|> range(start: time(v: "{flux_time(start_time)}"))'
            else:
                time_range = '|> range(start: -1h)'  # Default to last hour
            
            protocol_filter_query = ""
            if protocol_filter:
                protocol = protocol_filter.upper()
                protocol_filter_query = f'|> filter(fn: (r) => r.protocol == "{protocol}")'
            
            query = f'''
            from(bucket: "{settings.INFLUXDB_BUCKET}")
                {time_range}
                |> filter(fn: (r) => r._measurement == "network_traffic")
                {protocol_filter_query}
                |> pivot(rowKey:["_time"], columnKey: ["_field"], valueColumn: "_value")
                |> sort(columns: ["_time"], desc: true)
                |> limit(n: {limit}, offset: {offset})
            '''
            
            result = self.query_api.query(org=settings.INFLUXDB_ORG, query=query)
            
            logs = []
            for table in result:
                for record in table.records:
                    log_entry = {
                        "id": f"log-{record.get_time().timestamp()}",
                        "timestamp": record.get_time().isoformat(),
                        "protocol": record.values.get("protocol", "unknown"),
                        "source_ip": record.values.get("source_ip", "unknown"),
                        "source_port": record.values.get("source_port", 0),
                        "dest_ip": record.values.get("dest_ip", "unknown"),
                        "dest_port": record.values.get("dest_port", 0),
                        "length": record.values.get("length", 0),
                        "summary": record.values.get("summary", ""),
                    }
                    logs.append(log_entry)
            
            return logs
            
        except Exception as e:
            logger.error(f"Failed to query InfluxDB: {e}")
            raise RuntimeError("InfluxDB query failed") from e
    
    def close(self):
        """Close the InfluxDB client connection."""
        if self.client:
            self.client.close()


# Global instance
influxdb_service = InfluxDBService()
