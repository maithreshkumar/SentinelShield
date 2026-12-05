from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Literal, Optional

from pydantic import BaseModel, Field


class DetectionCategory(str, Enum):
    SQL_INJECTION = "SQL_INJECTION"
    XSS = "XSS"
    LFI = "LFI"
    DIRECTORY_TRAVERSAL = "DIRECTORY_TRAVERSAL"
    COMMAND_INJECTION = "COMMAND_INJECTION"
    RATE_LIMIT = "RATE_LIMIT"
    BRUTE_FORCE = "BRUTE_FORCE"
    AUTOMATED_SCANNING = "AUTOMATED_SCANNING"
    NONE = "NONE"


class Classification(str, Enum):
    normal = "normal"
    suspicious = "suspicious"
    malicious = "malicious"
    NORMAL = "normal"
    SUSPICIOUS = "suspicious"
    MALICIOUS = "malicious"


class Decision(str, Enum):
    allow = "allow"
    block = "block"
    ALLOW = "allow"
    BLOCK = "block"


class InspectionSurface(str, Enum):
    url = "url"
    query = "query"
    headers = "headers"
    body = "body"
    rate_limiter = "rate_limiter"
    none = "none"
    URL = "url"
    QUERY = "query"
    HEADERS = "headers"
    BODY = "body"
    RATE_LIMITER = "rate_limiter"
    NONE = "none"


class IPFlagStatus(str, Enum):
    clean = "clean"
    temporary_flagged = "temporary_flagged"
    permanent_flagged = "permanent_flagged"
    CLEAN = "clean"
    TEMPORARY_FLAGGED = "temporary_flagged"
    PERMANENT_FLAGGED = "permanent_flagged"


class RuleDefinition(BaseModel):
    rule_id: str
    name: str
    category: DetectionCategory
    severity: Literal["suspicious", "malicious"]
    targets: list[Literal["url", "query", "headers", "body"]]
    pattern: str
    default_action: Decision
    description: str = ""


class RuleMatch(BaseModel):
    rule_id: str
    name: str
    category: DetectionCategory
    severity: Literal["suspicious", "malicious"]
    surface: InspectionSurface
    evidence: str


class InspectionResult(BaseModel):
    classification: Classification
    detection_category: DetectionCategory
    matched_categories: list[DetectionCategory] = Field(default_factory=list)
    matched_rules: list[RuleMatch] = Field(default_factory=list)
    matched_surface: InspectionSurface = InspectionSurface.none
    decision: Decision
    evidence: str = ""


class RateLimitDecision(BaseModel):
    allowed: bool
    detection_category: DetectionCategory = DetectionCategory.NONE
    ip_status: IPFlagStatus = IPFlagStatus.clean
    reason: str = ""
    request_count_in_window: int = 0
    violation_count: int = 0
    expires_at: Optional[datetime] = None


class SecurityEvent(BaseModel):
    event_id: str
    timestamp: str
    source_ip: str
    method: str
    path: str
    query_string: str = ""
    classification: Classification
    detection_category: DetectionCategory
    matched_categories: list[DetectionCategory] = Field(default_factory=list)
    matched_rules: list[str] = Field(default_factory=list)
    matched_surface: InspectionSurface
    decision: Decision
    status_code: int
    evidence: str = ""
    ip_status: IPFlagStatus
    alert_id: Optional[str] = None


class AlertEvent(BaseModel):
    alert_id: str
    timestamp: str
    source_ip: str
    severity: Literal["low", "medium", "high", "critical"]
    category: DetectionCategory
    decision: Decision
    message: str
    event_id: Optional[str] = None


class FlaggedIPState(BaseModel):
    source_ip: str
    status: IPFlagStatus
    violation_count: int = 0
    total_requests: int = 0
    reasons: list[str] = Field(default_factory=list)
    first_seen: str
    last_seen: str
    expires_at: Optional[str] = None
