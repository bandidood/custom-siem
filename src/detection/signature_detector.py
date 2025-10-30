"""Signature-based threat detection engine."""
import re
import hashlib
import uuid
from typing import List, Dict, Any, Optional, Set
from datetime import datetime
from loguru import logger

from src.detection.models import (
    ThreatSignature,
    ThreatDetection,
    IOCIndicator,
    IOCType,
    ThreatLevel,
    SignatureType,
)


class SignatureDetector:
    """Engine for signature-based threat detection."""

    def __init__(self) -> None:
        """Initialize signature detector."""
        self.signatures: Dict[str, ThreatSignature] = {}
        self.ioc_cache: Dict[IOCType, Set[str]] = {
            ioc_type: set() for ioc_type in IOCType
        }
        logger.info("Signature detector initialized")

    def add_signature(self, signature: ThreatSignature) -> None:
        """
        Add or update a threat signature.

        Args:
            signature: Threat signature to add
        """
        self.signatures[signature.signature_id] = signature
        
        # Cache IOCs for fast lookup
        for ioc in signature.iocs:
            if ioc.active:
                self.ioc_cache[ioc.ioc_type].add(ioc.value.lower())
        
        logger.info(f"Added signature: {signature.signature_id} - {signature.name}")

    def remove_signature(self, signature_id: str) -> bool:
        """
        Remove a signature.

        Args:
            signature_id: ID of signature to remove

        Returns:
            True if removed, False if not found
        """
        if signature_id in self.signatures:
            signature = self.signatures[signature_id]
            
            # Remove IOCs from cache
            for ioc in signature.iocs:
                if ioc.value.lower() in self.ioc_cache[ioc.ioc_type]:
                    self.ioc_cache[ioc.ioc_type].remove(ioc.value.lower())
            
            del self.signatures[signature_id]
            logger.info(f"Removed signature: {signature_id}")
            return True
        return False

    def get_signature(self, signature_id: str) -> Optional[ThreatSignature]:
        """Get a signature by ID."""
        return self.signatures.get(signature_id)

    def list_signatures(
        self, enabled_only: bool = False, signature_type: Optional[SignatureType] = None
    ) -> List[ThreatSignature]:
        """
        List all signatures.

        Args:
            enabled_only: Only return enabled signatures
            signature_type: Filter by signature type

        Returns:
            List of signatures
        """
        sigs = list(self.signatures.values())
        
        if enabled_only:
            sigs = [s for s in sigs if s.enabled]
        
        if signature_type:
            sigs = [s for s in sigs if s.signature_type == signature_type]
        
        return sigs

    def add_ioc(self, ioc: IOCIndicator) -> None:
        """
        Add an IOC to the cache.

        Args:
            ioc: IOC indicator to add
        """
        if ioc.active:
            self.ioc_cache[ioc.ioc_type].add(ioc.value.lower())
            logger.info(f"Added IOC: {ioc.ioc_type.value} - {ioc.value}")

    def scan_log(self, log_entry: Dict[str, Any]) -> List[ThreatDetection]:
        """
        Scan a log entry against all signatures.

        Args:
            log_entry: Log entry to scan

        Returns:
            List of threat detections
        """
        detections = []
        
        # Extract fields from log
        message = str(log_entry.get("message", ""))
        source_ip = log_entry.get("ip_address") or log_entry.get("source_ip")
        dest_ip = log_entry.get("destination_ip")
        user = log_entry.get("user")
        host = log_entry.get("host")
        process = log_entry.get("process")
        
        # Scan against all enabled signatures
        for signature in self.signatures.values():
            if not signature.enabled:
                continue
            
            detection = self._check_signature(
                signature, log_entry, message, source_ip, dest_ip, user, host, process
            )
            
            if detection:
                detections.append(detection)
        
        return detections

    def _check_signature(
        self,
        signature: ThreatSignature,
        log_entry: Dict[str, Any],
        message: str,
        source_ip: Optional[str],
        dest_ip: Optional[str],
        user: Optional[str],
        host: Optional[str],
        process: Optional[str],
    ) -> Optional[ThreatDetection]:
        """Check if a signature matches the log entry."""
        matched_patterns = []
        matched_keywords = []
        matched_iocs = []
        confidence = 0.0
        
        # Check patterns
        for pattern in signature.patterns:
            try:
                if re.search(pattern, message, re.IGNORECASE):
                    matched_patterns.append(pattern)
                    confidence += 0.3
            except re.error as e:
                logger.warning(f"Invalid regex pattern '{pattern}': {e}")
        
        # Check keywords
        message_lower = message.lower()
        for keyword in signature.keywords:
            if keyword.lower() in message_lower:
                matched_keywords.append(keyword)
                confidence += 0.2
        
        # Check IOCs
        matched_iocs.extend(self._check_iocs(signature, source_ip, IOCType.IP_ADDRESS))
        matched_iocs.extend(self._check_iocs(signature, dest_ip, IOCType.IP_ADDRESS))
        matched_iocs.extend(self._check_iocs(signature, process, IOCType.PROCESS_NAME))
        
        # Extract domains/URLs from message
        domains = re.findall(r'\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9][a-z0-9-]{0,61}[a-z0-9]\b', message, re.IGNORECASE)
        for domain in domains:
            matched_iocs.extend(self._check_iocs(signature, domain, IOCType.DOMAIN))
        
        if matched_iocs:
            confidence += 0.5
        
        # Check process names
        if process and signature.process_names:
            for proc_name in signature.process_names:
                if proc_name.lower() in process.lower():
                    confidence += 0.3
                    break
        
        # Check file paths in message
        if signature.file_paths:
            for file_path in signature.file_paths:
                if file_path.lower() in message_lower:
                    confidence += 0.3
                    break
        
        # Normalize confidence
        confidence = min(confidence, 1.0)
        
        # Check if confidence meets threshold
        if confidence >= signature.confidence_threshold and (
            matched_patterns or matched_keywords or matched_iocs
        ):
            # Calculate severity score
            severity_map = {
                ThreatLevel.INFO: 2.0,
                ThreatLevel.LOW: 4.0,
                ThreatLevel.MEDIUM: 6.0,
                ThreatLevel.HIGH: 8.0,
                ThreatLevel.CRITICAL: 10.0,
            }
            severity_score = severity_map.get(signature.threat_level, 5.0) * confidence
            
            detection = ThreatDetection(
                detection_id=str(uuid.uuid4()),
                signature_id=signature.signature_id,
                signature_name=signature.name,
                signature_type=signature.signature_type,
                threat_level=signature.threat_level,
                confidence=confidence,
                matched_patterns=matched_patterns,
                matched_iocs=matched_iocs,
                matched_keywords=matched_keywords,
                source_ip=source_ip,
                destination_ip=dest_ip,
                user=user,
                host=host,
                process=process,
                raw_log=str(log_entry),
                extracted_data=self._extract_data(log_entry, message),
                mitre_tactics=signature.mitre_tactics,
                mitre_techniques=signature.mitre_techniques,
                severity_score=severity_score,
                tags=signature.tags,
            )
            
            logger.warning(
                f"Threat detected: {signature.name} "
                f"(confidence: {confidence:.2f}, severity: {severity_score:.1f})"
            )
            
            return detection
        
        return None

    def _check_iocs(
        self, signature: ThreatSignature, value: Optional[str], ioc_type: IOCType
    ) -> List[Dict[str, Any]]:
        """Check if a value matches any IOCs of given type."""
        if not value:
            return []
        
        matched = []
        value_lower = value.lower()
        
        # Check cached IOCs
        if value_lower in self.ioc_cache[ioc_type]:
            # Find the actual IOC object
            for ioc in signature.iocs:
                if ioc.ioc_type == ioc_type and ioc.value.lower() == value_lower:
                    matched.append({
                        "type": ioc_type.value,
                        "value": value,
                        "description": ioc.description,
                        "threat_level": ioc.threat_level.value,
                        "confidence": ioc.confidence,
                    })
        
        return matched

    def _extract_data(self, log_entry: Dict[str, Any], message: str) -> Dict[str, Any]:
        """Extract relevant data from log entry."""
        extracted = {}
        
        # Extract IPs
        ips = re.findall(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', message)
        if ips:
            extracted["ips"] = list(set(ips))
        
        # Extract domains
        domains = re.findall(
            r'\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9][a-z0-9-]{0,61}[a-z0-9]\b',
            message,
            re.IGNORECASE
        )
        if domains:
            extracted["domains"] = list(set(domains))
        
        # Extract URLs
        urls = re.findall(r'https?://[^\s]+', message)
        if urls:
            extracted["urls"] = urls
        
        # Extract file paths (Windows and Linux)
        file_paths = re.findall(r'(?:[A-Za-z]:\\[\\\w\s.-]+|/[\w/.-]+)', message)
        if file_paths:
            extracted["file_paths"] = list(set(file_paths))
        
        # Extract hashes (MD5, SHA1, SHA256)
        hashes = re.findall(r'\b[a-fA-F0-9]{32}\b|\b[a-fA-F0-9]{40}\b|\b[a-fA-F0-9]{64}\b', message)
        if hashes:
            extracted["hashes"] = hashes
        
        # Extract email addresses
        emails = re.findall(r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b', message)
        if emails:
            extracted["emails"] = emails
        
        return extracted

    def get_statistics(self) -> Dict[str, Any]:
        """Get detector statistics."""
        enabled_sigs = [s for s in self.signatures.values() if s.enabled]
        
        sig_by_type = {}
        for sig in self.signatures.values():
            sig_type = sig.signature_type.value
            sig_by_type[sig_type] = sig_by_type.get(sig_type, 0) + 1
        
        sig_by_level = {}
        for sig in self.signatures.values():
            level = sig.threat_level.value
            sig_by_level[level] = sig_by_level.get(level, 0) + 1
        
        ioc_counts = {
            ioc_type.value: len(values)
            for ioc_type, values in self.ioc_cache.items()
        }
        
        return {
            "total_signatures": len(self.signatures),
            "enabled_signatures": len(enabled_sigs),
            "signatures_by_type": sig_by_type,
            "signatures_by_level": sig_by_level,
            "total_iocs": sum(len(v) for v in self.ioc_cache.values()),
            "iocs_by_type": ioc_counts,
        }

    def bulk_add_iocs(self, iocs: List[IOCIndicator]) -> int:
        """
        Add multiple IOCs at once.

        Args:
            iocs: List of IOC indicators

        Returns:
            Number of IOCs added
        """
        count = 0
        for ioc in iocs:
            if ioc.active:
                self.add_ioc(ioc)
                count += 1
        
        logger.info(f"Added {count} IOCs to cache")
        return count

    def clear_ioc_cache(self, ioc_type: Optional[IOCType] = None) -> None:
        """
        Clear IOC cache.

        Args:
            ioc_type: Specific IOC type to clear, or None for all
        """
        if ioc_type:
            self.ioc_cache[ioc_type].clear()
            logger.info(f"Cleared IOC cache for type: {ioc_type.value}")
        else:
            for cache in self.ioc_cache.values():
                cache.clear()
            logger.info("Cleared all IOC caches")
