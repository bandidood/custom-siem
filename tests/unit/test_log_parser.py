"""Unit tests for log parser."""
import pytest
from src.ingestion.log_parser import LogParser


@pytest.fixture
def parser():
    """Create log parser instance."""
    return LogParser()


def test_parse_syslog(parser):
    """Test syslog format parsing."""
    log = "Dec 10 12:34:56 hostname sshd[1234]: Failed password for user from 192.168.1.1"
    result = parser.parse(log)
    
    assert result["parsed"] is True
    assert result["source"] == "syslog"
    assert result["host"] == "hostname"
    assert "Failed password" in result["message"]


def test_parse_apache_log(parser):
    """Test Apache log format parsing."""
    log = '192.168.1.1 - - [10/Dec/2023:12:34:56 +0000] "GET /index.html HTTP/1.1" 200 1234'
    result = parser.parse(log)
    
    assert result["parsed"] is True
    assert result["source"] == "apache"
    assert result["ip_address"] == "192.168.1.1"
    assert result["http_method"] == "GET"
    assert result["http_status"] == 200


def test_parse_json_log(parser):
    """Test JSON log format parsing."""
    log = '{"timestamp": "2023-12-10T12:34:56Z", "severity": "error", "message": "Test error"}'
    result = parser.parse(log)
    
    assert result["parsed"] is True
    assert result["severity"] == "error"
    assert result["message"] == "Test error"


def test_parse_unknown_format(parser):
    """Test fallback for unknown format."""
    log = "This is an unknown log format"
    result = parser.parse(log)
    
    assert result["parsed"] is False
    assert result["raw_log"] == log
    assert result["message"] == log


def test_severity_determination(parser):
    """Test severity level determination."""
    error_log = '192.168.1.1 - - [10/Dec/2023:12:34:56 +0000] "GET /index.html HTTP/1.1" 500 1234'
    result = parser.parse(error_log)
    assert result["severity"] == "high"
    
    warning_log = '192.168.1.1 - - [10/Dec/2023:12:34:56 +0000] "GET /index.html HTTP/1.1" 404 1234'
    result = parser.parse(warning_log)
    assert result["severity"] == "medium"
