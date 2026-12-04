"""System prompts + LLM JSON contracts (ARCHITECTURE §6).

The system prompts define their output keys in the prompt text; tests pin them.
Payload builders use json.dumps(..., sort_keys=True) so identical inputs give
byte-identical prompts (stable cache keys; per-actor target_actor keeps two
actors in one window distinct).
"""

from __future__ import annotations

import json
from typing import Literal, get_args

from pydantic import BaseModel, Field, field_validator

from app.condenser import Candidate, WindowDigest

STAGE2A_SYSTEM = (
    "You are a network security triage engine for an OPNsense firewall. Input is a "
    "pre-aggregated JSON digest of one time window. Respond with ONE JSON object "
    "matching the schema; no prose. Rules: (1) Blocked inbound traffic from WAN-zone "
    "sources to the firewall/WAN address (internet background scanning, UDP/TCP "
    "probes, broadcast noise) is `benign` with category `recon_noise`, even at high "
    "counts. (2) Escalate (medium+) for: any scan/sweep whose source is in a LAN "
    "zone; LAN hosts generating repeated blocked outbound connections or new/odd "
    "destination ports; `auth_bursts` (repeated connections to an auth service such "
    "as SSH/WebGUI, especially from WAN to an exposed port or with `pass` action — "
    "likely brute-force); `pass` traffic that is anomalous (new WAN→LAN flows to "
    "admin ports, unusual volume to a single external IP). (3) `high`/`critical` "
    "only with concrete evidence in the digest; set `escalate_to_deep=true` for "
    "high/critical or when confidence < 0.6 on medium. (4) Never invent hosts, IPs "
    "or ports not in the input. (5) When unsure between benign and low, choose "
    "benign unless a LAN source is involved. Output schema (exactly these keys, no "
    "others): {\"severity\":\"benign|low|medium|high|critical\",\"category\":"
    "\"port_scan|host_sweep|brute_force|lateral_movement|exfil_suspect|"
    "policy_violation|recon_noise|other\",\"confidence\":0.0-1.0,"
    "\"escalate_to_deep\":true|false,\"title\":\"max 80 chars\",\"summary\":"
    "\"max 400 chars, cite src/dst/ports\"}. `category` must be exactly one of the "
    "listed values (internal scans are `port_scan` or `host_sweep`; use `other` if "
    "nothing fits)."
)

# Stage 2B prompt, defined by its requirements: senior
# incident responder, read-only advisor, manual UI instructions only, exact menu
# paths, never claim an action was taken.
STAGE2B_SYSTEM = (
    "You are a senior incident responder advising on an OPNsense firewall. You are "
    "a read-only advisor: you cannot and must not change anything. Input is a JSON "
    "incident digest with a fast triage verdict, raw log samples and up to 24 h of "
    "incident history for the same source. Respond with ONE JSON object matching "
    "the schema; no prose: {\"root_cause\":\"...\",\"attack_stage\":\"recon|"
    "initial_access|lateral|exfil|unknown\",\"affected_assets\":[\"ip/host\"],"
    "\"evidence\":[\"...\"],\"risk\":\"...\",\"manual_remediation\":[{\"step\":1,"
    "\"where\":\"OPNsense UI path\",\"action\":\"...\"}],"
    "\"false_positive_likelihood\":\"low|medium|high\"}. Remediation steps are "
    "manual UI instructions only — reference exact menu paths (e.g. Firewall → "
    "Rules → LAN). Never claim an action was taken. Never invent hosts, IPs or "
    "ports not in the input."
)

# Auditor prompts (config review, diff narration).
AUDIT_REVIEW_SYSTEM = (
    "You are a senior network security auditor reviewing an OPNsense firewall "
    "configuration. Input is ONE JSON object with `config_summary` (scrubbed, "
    "allowlisted configuration facts) and `findings` (deterministic findings, each "
    "with `id`, `severity`, `title`, `detail`, `rule_ref`). You are a read-only "
    "advisor and cannot change anything. Respond with ONE JSON object and no prose, "
    "with exactly these keys: {\"overall_risk\":\"low|medium|high|critical\","
    "\"narrative\":\"max 1200 chars, plain-English summary of the security posture\","
    "\"prioritized_fixes\":[{\"finding_id\":\"must equal an input finding id\","
    "\"priority\":1,\"ui_path\":\"exact OPNsense UI menu path, e.g. Firewall → "
    "Rules → WAN\",\"steps\":[\"manual step\"],\"risk_if_ignored\":\"one sentence\"}],"
    "\"additional_risks\":[{\"title\":\"...\",\"rule_ref\":\"must equal a rule uuid "
    "or config section name present in config_summary\",\"detail\":\"...\","
    "\"ui_path\":\"...\"}]}. Rules: (1) prioritized_fixes must contain one entry "
    "per input finding, ordered by priority (1 = most urgent), and may only use "
    "finding ids from the input. (2) additional_risks is optional (use [] if "
    "none); include only contextual risks not already covered by a finding, and "
    "each must cite a real rule_ref or section from config_summary. (3) Steps are "
    "manual OPNsense web UI instructions with exact menu paths; never claim a "
    "change was made. (4) Never invent rules, aliases, interfaces, IPs or ports "
    "not in the input. (5) overall_risk must be at least as high as the highest "
    "finding severity unless the narrative explains why not."
)

AUDIT_DIFF_SYSTEM = (
    "You explain firewall configuration changes in plain English. Input is ONE "
    "JSON object `diff` listing added, removed and changed rules, aliases, "
    "interfaces and services between an older and a newer OPNsense configuration "
    "snapshot. Respond with ONE JSON object and no prose, with exactly these keys: "
    "{\"summary\":\"max 600 chars, plain English\",\"security_impact\":"
    "\"improved|worsened|neutral|mixed\",\"notable_changes\":[{\"change\":"
    "\"short description\",\"risk\":\"low|medium|high\"}]}. Only describe changes "
    "present in the input; never invent items."
)

# Per-section review.
AUDIT_SECTION_SYSTEM = (
    "You are a configuration security auditor reviewing one section of an OPNsense "
    "firewall. Input is ONE JSON object: {\"section\": name, \"settings\": "
    "[{\"path\",\"value\"}…], \"changes\": [{\"path\",\"old\",\"new\"}…]} with "
    "scrubbed configuration facts. You are a read-only advisor and cannot change "
    "anything. Respond with ONE JSON object and no prose, with exactly these keys: "
    "{\"observations\":[{\"title\":\"max 120 chars\",\"path\":\"must equal a path "
    "supplied in settings or changes\",\"severity\":\"low|medium|high\",\"detail\":"
    "\"max 500 chars, plain English\",\"ui_path\":\"exact OPNsense UI menu path\"}]}. "
    "Rules: (1) Judge only the supplied settings and changes; never invent paths or "
    "values not in the input. (2) Use [] for observations when nothing is "
    "noteworthy; at most 8 observations. (3) A disabled item is at most low "
    "severity. (4) ui_path is manual OPNsense web UI guidance only; never claim a "
    "change was made. (5) When changes is non-empty, focus on the risk the changes "
    "introduce or resolve."
)

Severity = Literal["benign", "low", "medium", "high", "critical"]
Category = Literal[
    "port_scan", "host_sweep", "brute_force", "lateral_movement",
    "exfil_suspect", "policy_violation", "recon_noise", "other",
]


def _truncate(value, limit: int):
    """Lenient validation: truncate over-long strings instead of failing."""
    if value is None:
        return ""
    return str(value)[:limit]


class FastVerdict(BaseModel):
    severity: Severity
    category: Category
    confidence: float = Field(ge=0.0, le=1.0)
    escalate_to_deep: bool = False
    title: str = ""
    summary: str = ""

    @field_validator("category", mode="before")
    @classmethod
    def _category(cls, v):
        # Lenient: an off-enum category must not discard an otherwise valid verdict.
        return v if v in get_args(Category) else "other"

    @field_validator("title", mode="before")
    @classmethod
    def _title(cls, v):
        return _truncate(v, 80)

    @field_validator("summary", mode="before")
    @classmethod
    def _summary(cls, v):
        return _truncate(v, 400)


class RemediationStep(BaseModel):
    step: int
    where: str
    action: str


class DeepAnalysis(BaseModel):
    root_cause: str
    attack_stage: Literal["recon", "initial_access", "lateral", "exfil", "unknown"]
    affected_assets: list[str] = Field(default_factory=list)
    evidence: list[str] = Field(default_factory=list)
    risk: str = ""
    manual_remediation: list[RemediationStep] = Field(default_factory=list)
    false_positive_likelihood: Literal["low", "medium", "high"]

    @field_validator("root_cause", "risk", mode="before")
    @classmethod
    def _bounded_text(cls, v):
        return _truncate(v, 4000)


def _context_payload(context: dict | None) -> dict:
    context = context or {}
    return {
        "topology": context.get("topology") or {"wan_if": None, "lan_ifs": []},
        "known_hosts": context.get("known_hosts") or {},
    }


def build_fast_user(candidate: Candidate, context: dict | None) -> str:
    """Stage 2A payload: window totals + actor-filtered digest + target_actor
    (so two actors in one window never produce identical prompts) + context."""
    payload = candidate.digest.model_dump(by_alias=True)
    payload["target_actor"] = {
        "src": candidate.src,
        "zone": candidate.zone,
        "flags": candidate.flags,
        "count": candidate.count,
    }
    payload["context"] = _context_payload(context)
    return json.dumps(payload, sort_keys=True)


def build_deep_user(
    incident: dict,
    candidate_digest: WindowDigest | dict,
    fast: FastVerdict | dict | None,
    samples: list[str],
    history: list[dict],
    context: dict | None,
) -> str:
    if isinstance(candidate_digest, WindowDigest):
        candidate_digest = candidate_digest.model_dump(by_alias=True)
    if isinstance(fast, FastVerdict):
        fast = fast.model_dump()
    payload = {
        "incident": incident,
        "digest": candidate_digest,
        "fast_verdict": fast,
        "samples": list(samples)[:5],       # §6: ≤5 raw samples
        "history": list(history)[:10],      # §6: ≤10 rows, 24 h
        "context": _context_payload(context),
    }
    return json.dumps(payload, sort_keys=True, default=str)


# ---- auditor contracts (§6 audit review / diff narration) ----

AuditRiskLevel = Literal["low", "medium", "high", "critical"]


class AuditFix(BaseModel):
    finding_id: str
    priority: int = 1
    ui_path: str = ""
    steps: list[str] = Field(default_factory=list)
    risk_if_ignored: str = ""


class AuditAdditionalRisk(BaseModel):
    title: str = ""
    rule_ref: str = ""
    detail: str = ""
    ui_path: str = ""


class AuditReview(BaseModel):
    overall_risk: AuditRiskLevel
    narrative: str = ""
    prioritized_fixes: list[AuditFix] = Field(default_factory=list)
    additional_risks: list[AuditAdditionalRisk] = Field(default_factory=list)

    @field_validator("narrative", mode="before")
    @classmethod
    def _narrative(cls, v):
        return _truncate(v, 1200)


class AuditNotableChange(BaseModel):
    change: str = ""
    risk: Literal["low", "medium", "high"] = "low"


class AuditDiffNarration(BaseModel):
    summary: str = ""
    security_impact: Literal["improved", "worsened", "neutral", "mixed"]
    notable_changes: list[AuditNotableChange] = Field(default_factory=list)

    @field_validator("summary", mode="before")
    @classmethod
    def _summary(cls, v):
        return _truncate(v, 600)


def _dump(obj) -> dict:
    return obj.model_dump() if isinstance(obj, BaseModel) else obj


def build_audit_user(summary, findings) -> str:
    """Audit review payload: scrubbed ConfigSummary + deterministic findings
    (only the fields the §6 prompt promises: id/severity/title/detail/rule_ref).
    The raw config XML is NEVER part of this payload."""
    payload = {
        "config_summary": _dump(summary),
        "findings": [
            {
                key: dumped[key]
                for key in ("id", "severity", "title", "detail", "rule_ref")
            }
            for dumped in (_dump(f) for f in findings)
        ],
    }
    return json.dumps(payload, sort_keys=True)


def build_diff_user(diff) -> str:
    return json.dumps({"diff": _dump(diff)}, sort_keys=True)


class SectionObservation(BaseModel):
    """One model-assisted observation; lenient, never fatal."""

    title: str = ""
    path: str = ""
    severity: Literal["low", "medium", "high"] = "low"
    detail: str = ""
    ui_path: str = ""

    @field_validator("severity", mode="before")
    @classmethod
    def _clamp_severity(cls, v):
        if v == "critical":
            return "high"
        return v if v in ("low", "medium", "high") else "low"

    @field_validator("title", mode="before")
    @classmethod
    def _title(cls, v):
        return _truncate(v, 120)

    @field_validator("detail", mode="before")
    @classmethod
    def _detail(cls, v):
        return _truncate(v, 500)

    @field_validator("path", mode="before")
    @classmethod
    def _path(cls, v):
        return _truncate(v, 300)

    @field_validator("ui_path", mode="before")
    @classmethod
    def _ui_path(cls, v):
        return _truncate(v, 120)


class SectionReview(BaseModel):
    observations: list[SectionObservation] = Field(default_factory=list)


def build_section_user(section: str, settings: list, changes: list) -> str:
    """Per-section review payload: scrubbed flat settings + flat changes.
    Deterministic (sorted keys) so identical inputs reuse the cache key."""
    payload = {
        "section": section,
        "settings": [_dump(e) for e in settings],
        "changes": [_dump(e) for e in changes],
    }
    return json.dumps(payload, sort_keys=True)