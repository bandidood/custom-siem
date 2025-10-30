"""Data models for advanced threat detection."""
from typing import Dict, List, Optional, Any
from pydantic import BaseModel, Field
from datetime import datetime
from enum import Enum


class ThreatLevel(str, Enum):
    """Threat severity levels."""
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class IOCType(str, Enum):
    """Indicator of Compromise types."""
    IP_ADDRESS = "ip_address"
    DOMAIN = "domain"
    URL = "url"
    FILE_HASH = "file_hash"
    EMAIL = "email"
    USER_AGENT = "user_agent"
    PROCESS_NAME = "process_name"
    REGISTRY_KEY = "registry_key"
    MUTEX = "mutex"


class SignatureType(str, Enum):
    """Types of threat signatures."""
    MALWARE = "malware"
    EXPLOIT = "exploit"
    C2_COMMUNICATION = "c2_communication"
    WEB_ATTACK = "web_attack"
    PRIVILEGE_ESCALATION = "privilege_escalation"
    DATA_EXFILTRATION = "data_exfiltration"
    LATERAL_MOVEMENT = "lateral_movement"
    PERSISTENCE = "persistence"
    CREDENTIAL_ACCESS = "credential_access"


class MitreTactic(str, Enum):
    """MITRE ATT&CK tactics."""
    RECONNAISSANCE = "reconnaissance"
    RESOURCE_DEVELOPMENT = "resource_development"
    INITIAL_ACCESS = "initial_access"
    EXECUTION = "execution"
    PERSISTENCE = "persistence"
    PRIVILEGE_ESCALATION = "privilege_escalation"
    DEFENSE_EVASION = "defense_evasion"
    CREDENTIAL_ACCESS = "credential_access"
    DISCOVERY = "discovery"
    LATERAL_MOVEMENT = "lateral_movement"
    COLLECTION = "collection"
    COMMAND_AND_CONTROL = "command_and_control"
    EXFILTRATION = "exfiltration"
    IMPACT = "impact"


class IOCIndicator(BaseModel):
    """Indicator of Compromise."""
    ioc_id: Optional[str] = None
    ioc_type: IOCType
    value: str
    description: Optional[str] = None
    threat_level: ThreatLevel = ThreatLevel.MEDIUM
    source: Optional[str] = None
    first_seen: datetime = Field(default_factory=datetime.utcnow)
    last_seen: datetime = Field(default_factory=datetime.utcnow)
    tags: List[str] = Field(default_factory=list)
    confidence: float = Field(default=1.0, ge=0.0, le=1.0)
    active: bool = True


class ThreatSignature(BaseModel):
    """Threat detection signature."""
    signature_id: str
    name: str
    description: str
    signature_type: SignatureType
    threat_level: ThreatLevel
    enabled: bool = True
    
    # Pattern matching
    patterns: List[str] = Field(default_factory=list, description="Regex patterns to match")
    keywords: List[str] = Field(default_factory=list, description="Keywords to search")
    iocs: List[IOCIndicator] = Field(default_factory=list, description="Associated IOCs")
    
    # Behavioral indicators
    process_names: List[str] = Field(default_factory=list)
    file_paths: List[str] = Field(default_factory=list)
    registry_keys: List[str] = Field(default_factory=list)
    network_patterns: List[str] = Field(default_factory=list)
    
    # MITRE ATT&CK mapping
    mitre_tactics: List[MitreTactic] = Field(default_factory=list)
    mitre_techniques: List[str] = Field(default_factory=list)
    
    # Metadata
    tags: List[str] = Field(default_factory=list)
    references: List[str] = Field(default_factory=list)
    author: Optional[str] = None
    created_at: datetime = Field(default_factory=datetime.utcnow)
    updated_at: datetime = Field(default_factory=datetime.utcnow)
    
    # Detection tuning
    false_positive_rate: float = Field(default=0.0, ge=0.0, le=1.0)
    confidence_threshold: float = Field(default=0.7, ge=0.0, le=1.0)


class ThreatDetection(BaseModel):
    """Detected threat instance."""
    detection_id: Optional[str] = None
    signature_id: str
    signature_name: str
    signature_type: SignatureType
    threat_level: ThreatLevel
    
    # Detection details
    detected_at: datetime = Field(default_factory=datetime.utcnow)
    confidence: float = Field(default=1.0, ge=0.0, le=1.0)
    
    # Matched indicators
    matched_patterns: List[str] = Field(default_factory=list)
    matched_iocs: List[Dict[str, Any]] = Field(default_factory=list)
    matched_keywords: List[str] = Field(default_factory=list)
    
    # Context
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    user: Optional[str] = None
    host: Optional[str] = None
    process: Optional[str] = None
    
    # Evidence
    raw_log: str
    extracted_data: Dict[str, Any] = Field(default_factory=dict)
    
    # MITRE mapping
    mitre_tactics: List[MitreTactic] = Field(default_factory=list)
    mitre_techniques: List[str] = Field(default_factory=list)
    
    # Response
    status: str = Field(default="new")  # new, investigating, confirmed, false_positive, resolved
    severity_score: float = Field(default=0.0, ge=0.0, le=10.0)
    tags: List[str] = Field(default_factory=list)


class ThreatIntelFeed(BaseModel):
    """Threat intelligence feed configuration."""
    feed_id: str
    name: str
    description: Optional[str] = None
    feed_url: Optional[str] = None
    feed_type: str  # ip_blocklist, domain_blocklist, hash_list, url_list
    enabled: bool = True
    update_interval: int = Field(default=3600, description="Update interval in seconds")
    last_updated: Optional[datetime] = None
    ioc_count: int = 0
    source: Optional[str] = None
    confidence: float = Field(default=0.8, ge=0.0, le=1.0)


class AttackChain(BaseModel):
    """Multi-stage attack chain detection."""
    chain_id: Optional[str] = None
    name: str
    description: str
    
    # Stages
    stages: List[Dict[str, Any]] = Field(
        default_factory=list,
        description="Ordered list of attack stages"
    )
    
    # Detection
    detected_stages: List[int] = Field(default_factory=list)
    completion_percentage: float = Field(default=0.0, ge=0.0, le=100.0)
    
    # Context
    target_host: Optional[str] = None
    target_user: Optional[str] = None
    source_ip: Optional[str] = None
    
    # Timeline
    first_stage_detected: Optional[datetime] = None
    last_stage_detected: Optional[datetime] = None
    
    # Threat assessment
    threat_level: ThreatLevel = ThreatLevel.MEDIUM
    confidence: float = Field(default=1.0, ge=0.0, le=1.0)
    
    # MITRE mapping
    mitre_tactics: List[MitreTactic] = Field(default_factory=list)
    mitre_techniques: List[str] = Field(default_factory=list)


class BehavioralAnomaly(BaseModel):
    """Behavioral anomaly detection result."""
    anomaly_id: Optional[str] = None
    anomaly_type: str
    description: str
    
    # Entity
    entity_type: str  # user, host, ip, process
    entity_id: str
    
    # Baseline deviation
    baseline_value: Optional[float] = None
    observed_value: Optional[float] = None
    deviation_score: float = Field(default=0.0, ge=0.0, le=10.0)
    
    # Detection
    detected_at: datetime = Field(default_factory=datetime.utcnow)
    confidence: float = Field(default=1.0, ge=0.0, le=1.0)
    
    # Context
    context: Dict[str, Any] = Field(default_factory=dict)
    evidence: List[str] = Field(default_factory=list)
    
    # Threat assessment
    threat_level: ThreatLevel = ThreatLevel.LOW
    is_true_positive: Optional[bool] = None
