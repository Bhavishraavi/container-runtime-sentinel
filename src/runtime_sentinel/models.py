"""Pydantic v2 models for Linux auditd events, Falco rules, process lineage, and drift detection."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field

SeverityType = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]


class SyscallEvent(BaseModel):
    """Normalized Linux syscall / auditd / container runtime event."""

    event_id: str
    timestamp: str
    label: Literal["attack", "benign"] = "benign"
    expected_rule_ids: list[str] = Field(default_factory=list)
    scenario: str = ""
    evt_type: str
    syscall_nr: int | None = None
    pid: int
    ppid: int
    uid: int = 0
    proc_name: str
    proc_pname: str = ""
    proc_exe: str = ""
    proc_cmdline: str = ""
    cwd: str = ""
    fd_name: str | None = None
    fd_sip: str | None = None
    fd_sport: int | None = None
    container_id: str = "host"
    container_image: str = "host"
    container_privileged: bool = False
    k8s_pod: str = ""
    audit_key: str = ""

    def falco_field(self, field_name: str) -> Any:
        """Resolve standard Falco field dotted names to normalized attributes."""
        mapping: dict[str, Any] = {
            "evt.type": self.evt_type,
            "proc.name": self.proc_name,
            "proc.pname": self.proc_pname,
            "proc.exe": self.proc_exe,
            "proc.cmdline": self.proc_cmdline,
            "proc.pid": self.pid,
            "proc.ppid": self.ppid,
            "user.uid": self.uid,
            "fd.name": self.fd_name,
            "fd.sip": self.fd_sip,
            "fd.sport": self.fd_sport,
            "container.id": self.container_id,
            "container.image.repository": self.container_image,
            "container.privileged": self.container_privileged,
            "k8s.pod.name": self.k8s_pod,
            "proc.cwd": self.cwd,
        }
        return mapping.get(field_name)


class FalcoRuleSpec(BaseModel):
    """Compiled Falco-compatible YAML rule with expanded condition string."""

    rule_id: str
    name: str
    description: str
    raw_condition: str
    expanded_condition: str
    priority: str
    tags: list[str] = Field(default_factory=list)
    mitre_techniques: list[str] = Field(default_factory=list)


class RuleEvaluationMetrics(BaseModel):
    """Detection metrics for one Falco rule evaluated against labeled telemetry."""

    rule_id: str
    name: str
    priority: str
    mitre_techniques: list[str] = Field(default_factory=list)
    tp: int
    fp: int
    tn: int
    fn: int
    precision: float
    recall: float
    f1: float
    fpr: float
    passed: bool
    matched_event_ids: list[str] = Field(default_factory=list)
    missed_event_ids: list[str] = Field(default_factory=list)
    false_positive_ids: list[str] = Field(default_factory=list)


class LineageAlert(BaseModel):
    """Suspicious process parent-child escape or reverse-shell lineage chain."""

    alert_id: str
    container_id: str
    container_image: str
    severity: SeverityType
    pattern_name: str
    mitre_technique: str
    chain_pids: list[int] = Field(default_factory=list)
    chain_names: list[str] = Field(default_factory=list)
    chain_cmdlines: list[str] = Field(default_factory=list)
    destination: str | None = None
    event_ids: list[str] = Field(default_factory=list)
    summary: str


class ProcessTreeNode(BaseModel):
    """Node in the reconstructed container/host process tree."""

    pid: int
    ppid: int
    proc_name: str
    cmdline: str
    container_id: str
    container_image: str
    uid: int
    flagged: bool = False
    flag_reason: str = ""
    children: list[int] = Field(default_factory=list)


class EventAnomalyScore(BaseModel):
    """Behavioral surprise score for an event relative to its container image baseline."""

    event_id: str
    container_image: str
    proc_name: str
    evt_type: str
    proc_cmdline: str
    label: Literal["attack", "benign"]
    surprise_score: float
    is_anomalous: bool
    reasons: list[str] = Field(default_factory=list)


class DriftReport(BaseModel):
    """Statistical distributional drift metrics between baseline and runtime telemetry."""

    baseline_events: int
    runtime_events: int
    syscall_jsd: float
    binary_jsd: float
    syscall_psi: float
    drift_detected: bool
    top_new_binaries: list[dict[str, Any]] = Field(default_factory=list)
    top_anomalous_events: list[EventAnomalyScore] = Field(default_factory=list)


class GateThresholds(BaseModel):
    """CI/CD quality gate thresholds for Falco rules and anomaly/drift evaluation."""

    min_precision: float = 0.90
    min_recall: float = 0.90
    max_fpr: float = 0.05


class SentinelReport(BaseModel):
    """Unified runtime detection, process-lineage, and behavioral drift report."""

    total_rules: int
    passed_rules: int
    total_events: int
    overall_precision: float
    overall_recall: float
    overall_f1: float
    overall_fpr: float
    ci_passed: bool
    thresholds: GateThresholds
    rule_metrics: list[RuleEvaluationMetrics] = Field(default_factory=list)
    lineage_alerts: list[LineageAlert] = Field(default_factory=list)
    process_trees: dict[str, list[ProcessTreeNode]] = Field(default_factory=dict)
    drift_report: DriftReport
