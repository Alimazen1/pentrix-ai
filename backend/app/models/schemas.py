"""
PENTRIX AI - request / response models (Pydantic).
"""
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class ScanAuth(BaseModel):
    """Optional authenticated-session credentials. Treated as secrets: used in memory for the
    scan only, never logged, stored, or echoed in the report."""
    kind: Optional[str] = Field(None, description="raw | form | bearer (auto-detected if omitted)")
    # Raw session
    cookies: Optional[str] = Field(None, description="Raw Cookie header value, e.g. 'session=abc; csrf=xyz'")
    headers: Optional[Dict[str, str]] = Field(None, description="Arbitrary request headers applied to in-scope requests")
    bearer_token: Optional[str] = Field(None, description="Bearer token; sent as 'Authorization: Bearer <token>'")
    # Form login
    login_url: Optional[str] = Field(None, description="Login endpoint (must be in-scope) to POST credentials to")
    username_field: Optional[str] = Field(None, description="Form field name for the username")
    password_field: Optional[str] = Field(None, description="Form field name for the password")
    username: Optional[str] = Field(None, description="Username value")
    password: Optional[str] = Field(None, description="Password value")
    extra_fields: Optional[Dict[str, str]] = Field(None, description="Extra form fields (e.g. CSRF token)")


class ScanRequest(BaseModel):
    target_url: str = Field(..., description="URL of the target to assess")
    authorized: bool = Field(
        ...,
        description="Must be True to confirm you hold explicit permission to test this target",
    )
    notes: Optional[str] = Field(None, description="Optional notes")
    layers: List[int] = Field(default_factory=lambda: [1, 2], description="Depth layers 1 and/or 2")
    ownership_token: Optional[str] = Field(None, description="Optional ownership token override")
    mode: str = Field("light", description="light (default, passive built-in checks), deep (adds nuclei "
                                            "templates + asset discovery + tech->CVE, read-only), or "
                                            "aggressive (deep + active exploitation payloads). deep and "
                                            "aggressive run on the owner instance or DNS-verified domains only.")
    include_nuclei: bool = Field(False, description="Alias for mode=deep")
    autonomous: bool = Field(False, description="Phase 3: let the autonomous AI agent plan and drive the scan "
                                                "stage (read-only actions, same safety gates as the base mode; "
                                                "owner instance or DNS-verified domains only)")
    auth: Optional[ScanAuth] = Field(None, description="Optional authenticated-session credentials "
                                     "(gated to owner / DNS-verified non-demo targets)")


class FindingOut(BaseModel):
    id: Optional[int] = None
    title: str
    severity: str
    category: Optional[str] = None
    check_type: Optional[str] = None
    check_id: Optional[str] = None
    cwe: Optional[str] = None
    description: Optional[str] = None
    evidence: Optional[str] = None
    remediation: Optional[str] = None
    url: Optional[str] = None
    cvss_score: Optional[float] = None
    cvss_vector: Optional[str] = None
    verified: Optional[bool] = None
    verdict: str = "PENDING"
    evidence_hash: Optional[str] = None
    case_file: Optional[Dict[str, Any]] = None
    remediation_state: str = "Open"
    remediation_history: List[Dict[str, Any]] = Field(default_factory=list)
    exploit_path: Optional[List[Dict[str, Any]]] = None
    standards: Optional[Dict[str, Any]] = None
    ready_fix: Optional[Dict[str, Any]] = None
    # Phase 1 (additive AI layer) - absent / None when AI is off or the finding was not eligible
    ai_verification: Optional[Dict[str, Any]] = None
    poc: Optional[Dict[str, Any]] = None
    ai_status: Optional[str] = None
    ai_reason: Optional[str] = None
    # Phase 2 - AI remediation guidance (the static `remediation` / `ready_fix` above stay the fallback)
    ai_remediation: Optional[Dict[str, Any]] = None
    ai_remediation_status: Optional[str] = None
    ai_remediation_reason: Optional[str] = None


class LogOut(BaseModel):
    id: Optional[int] = None
    level: str
    message: str
    created_at: str


class StageOut(BaseModel):
    key: str
    label: str
    state: str
    detail: str = ""
    started_at: Optional[str] = None
    finished_at: Optional[str] = None


class ScanStatus(BaseModel):
    id: str
    target_url: str
    status: str
    authorized: bool
    progress: int
    current_stage: str
    created_at: str
    updated_at: str
    summary: Dict[str, Any] = Field(default_factory=dict)
    error: Optional[str] = None
    stages: List[StageOut] = Field(default_factory=list)
    memory: Optional[Dict[str, Any]] = None
    findings: List[FindingOut] = Field(default_factory=list)
    logs: List[LogOut] = Field(default_factory=list)
    depth_layers: List[int] = Field(default_factory=list)
    attack_classes: List[str] = Field(default_factory=list)
    is_demo: bool = False
    coverage: Optional[Dict[str, Any]] = None


class ScanCreated(BaseModel):
    id: str
    message: str
    target_url: str
    is_demo: bool = False


class OwnershipIssue(BaseModel):
    host: str


class OwnershipVerify(BaseModel):
    host: str
    token: Optional[str] = None


class FixDeployedBody(BaseModel):
    note: str = ""
