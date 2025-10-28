"""Log parser to handle various log formats."""
import re
import json
from typing import Dict, Any, Optional
from datetime import datetime
from loguru import logger


class LogParser:
    """Parses various log formats into standardized structure."""
    
    def __init__(self) -> None:
        """Initialize log parser with regex patterns."""
        self.patterns = {
            "syslog": re.compile(
                r'^(?P<timestamp>\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+'
                r'(?P<host>\S+)\s+(?P<process>\S+?)(\[(?P<pid>\d+)\])?:\s+'
                r'(?P<message>.+)$'
            ),
            "apache": re.compile(
                r'^(?P<ip>[\d\.]+)\s+-\s+-\s+\[(?P<timestamp>[^\]]+)\]\s+'
                r'"(?P<method>\S+)\s+(?P<path>\S+)\s+(?P<protocol>[^"]+)"\s+'
                r'(?P<status>\d+)\s+(?P<size>\d+|\-).*$'
            ),
            "nginx": re.compile(
                r'^(?P<ip>[\d\.]+)\s+-\s+-\s+\[(?P<timestamp>[^\]]+)\]\s+'
                r'"(?P<method>\S+)\s+(?P<path>\S+)\s+(?P<protocol>[^"]+)"\s+'
                r'(?P<status>\d+)\s+(?P<size>\d+).*$'
            ),
            "windows_event": re.compile(
                r'^(?P<timestamp>\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})\s+'
                r'(?P<level>\w+)\s+(?P<source>\S+)\s+(?P<event_id>\d+)\s+'
                r'(?P<message>.+)$'
            )
        }
    
    def parse(self, raw_log: str, log_type: Optional[str] = None) -> Dict[str, Any]:
        """
        Parse a raw log entry into structured format.
        
        Args:
            raw_log: Raw log string
            log_type: Optional log type hint (syslog, apache, nginx, etc.)
            
        Returns:
            Structured log dictionary
        """
        # Try JSON parsing first
        try:
            parsed = json.loads(raw_log)
            return self._normalize_json_log(parsed)
        except json.JSONDecodeError:
            pass
        
        # Try specific pattern if log_type is provided
        if log_type and log_type in self.patterns:
            match = self.patterns[log_type].match(raw_log)
            if match:
                return self._build_structured_log(match.groupdict(), log_type, raw_log)
        
        # Try all patterns
        for log_format, pattern in self.patterns.items():
            match = pattern.match(raw_log)
            if match:
                return self._build_structured_log(match.groupdict(), log_format, raw_log)
        
        # Fallback to basic parsing
        return self._basic_parse(raw_log)
    
    def _normalize_json_log(self, log_data: Dict[str, Any]) -> Dict[str, Any]:
        """Normalize JSON log to standard format."""
        return {
            "timestamp": log_data.get("timestamp", datetime.utcnow().isoformat()),
            "source": log_data.get("source", "unknown"),
            "severity": log_data.get("severity", "info"),
            "message": log_data.get("message", str(log_data)),
            "host": log_data.get("host", "unknown"),
            "user": log_data.get("user"),
            "ip_address": log_data.get("ip_address"),
            "event_type": log_data.get("event_type", "log"),
            "raw_log": json.dumps(log_data),
            "parsed": True
        }
    
    def _build_structured_log(
        self,
        matched: Dict[str, str],
        log_type: str,
        raw_log: str
    ) -> Dict[str, Any]:
        """Build structured log from regex matches."""
        structured: Dict[str, Any] = {
            "timestamp": self._parse_timestamp(matched.get("timestamp", "")),
            "source": log_type,
            "severity": self._determine_severity(matched),
            "message": matched.get("message", raw_log),
            "host": matched.get("host", "unknown"),
            "raw_log": raw_log,
            "parsed": True
        }
        
        # Add log-type specific fields
        if log_type in ["apache", "nginx"]:
            structured.update({
                "ip_address": matched.get("ip"),
                "http_method": matched.get("method"),
                "http_path": matched.get("path"),
                "http_status": int(matched.get("status", 0)),
                "event_type": "web_access"
            })
        elif log_type == "windows_event":
            structured.update({
                "event_id": matched.get("event_id"),
                "event_type": "windows_event"
            })
        
        return structured
    
    def _basic_parse(self, raw_log: str) -> Dict[str, Any]:
        """Basic fallback parsing."""
        return {
            "timestamp": datetime.utcnow().isoformat(),
            "source": "unknown",
            "severity": "info",
            "message": raw_log,
            "host": "unknown",
            "event_type": "log",
            "raw_log": raw_log,
            "parsed": False
        }
    
    def _parse_timestamp(self, timestamp_str: str) -> str:
        """Parse various timestamp formats to ISO format."""
        if not timestamp_str:
            return datetime.utcnow().isoformat()
        
        formats = [
            "%b %d %H:%M:%S",  # Syslog format
            "%d/%b/%Y:%H:%M:%S %z",  # Apache format
            "%Y-%m-%d %H:%M:%S",  # Windows Event format
        ]
        
        for fmt in formats:
            try:
                dt = datetime.strptime(timestamp_str.split()[0] if ' ' in timestamp_str else timestamp_str, fmt)
                # Add current year if not present
                if dt.year == 1900:
                    dt = dt.replace(year=datetime.now().year)
                return dt.isoformat()
            except ValueError:
                continue
        
        logger.warning(f"Could not parse timestamp: {timestamp_str}")
        return datetime.utcnow().isoformat()
    
    def _determine_severity(self, matched: Dict[str, str]) -> str:
        """Determine log severity from matched fields."""
        # Check for explicit level field
        level = matched.get("level", "").lower()
        if level in ["error", "critical", "alert", "emergency"]:
            return "high"
        elif level in ["warning", "warn"]:
            return "medium"
        elif level in ["info", "notice", "debug"]:
            return "low"
        
        # Check HTTP status codes
        status = matched.get("status", "")
        if status:
            try:
                code = int(status)
                if code >= 500:
                    return "high"
                elif code >= 400:
                    return "medium"
            except ValueError:
                pass
        
        return "low"
