"""Unified Falco rule evaluation, lineage detection, behavioral drift, and SARIF reporting."""

from __future__ import annotations

from pathlib import Path

from runtime_sentinel.anomaly import analyze_behavioral_drift
from runtime_sentinel.auditd_parser import load_jsonl_telemetry
from runtime_sentinel.falco_engine import CompiledFalcoRule, load_falco_rules
from runtime_sentinel.lineage import build_process_trees
from runtime_sentinel.models import (
    GateThresholds,
    RuleEvaluationMetrics,
    SentinelReport,
    SyscallEvent,
)


def _metrics(tp: int, fp: int, tn: int, fn: int) -> tuple[float, float, float, float]:
    prec = tp / (tp + fp) if (tp + fp) > 0 else (1.0 if fn == 0 else 0.0)
    rec = tp / (tp + fn) if (tp + fn) > 0 else 1.0
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    f1 = (2 * prec * rec) / (prec + rec) if (prec + rec) > 0 else 0.0
    return round(prec, 4), round(rec, 4), round(f1, 4), round(fpr, 4)


def evaluate_sentinel_suite(
    rules_dir: Path,
    baseline_path: Path,
    runtime_path: Path,
    thresholds: GateThresholds | None = None,
) -> tuple[list[CompiledFalcoRule], SentinelReport]:
    """Run Falco rules, process lineage reconstruction, and baseline drift analysis."""
    active_thresholds = thresholds or GateThresholds()
    compiled_rules = load_falco_rules(rules_dir)
    baseline_events = load_jsonl_telemetry(baseline_path)
    runtime_events = load_jsonl_telemetry(runtime_path)

    return evaluate_events(compiled_rules, baseline_events, runtime_events, active_thresholds)


def evaluate_events(
    compiled_rules: list[CompiledFalcoRule],
    baseline_events: list[SyscallEvent],
    runtime_events: list[SyscallEvent],
    thresholds: GateThresholds,
) -> tuple[list[CompiledFalcoRule], SentinelReport]:
    """Score compiled Falco rules and runtime behavioral analytics on in-memory events."""
    rule_metrics: list[RuleEvaluationMetrics] = []
    tot_tp = tot_fp = tot_tn = tot_fn = 0

    for cr in compiled_rules:
        rid = cr.spec.rule_id
        tp = fp = tn = fn = 0
        matched_ids: list[str] = []
        missed_ids: list[str] = []
        fp_ids: list[str] = []

        for ev in runtime_events:
            expected = rid in ev.expected_rule_ids
            matched = cr.matches(ev)
            if matched and expected:
                tp += 1
                matched_ids.append(ev.event_id)
            elif matched and not expected:
                fp += 1
                matched_ids.append(ev.event_id)
                fp_ids.append(ev.event_id)
            elif not matched and expected:
                fn += 1
                missed_ids.append(ev.event_id)
            else:
                tn += 1

        tot_tp += tp
        tot_fp += fp
        tot_tn += tn
        tot_fn += fn
        prec, rec, f1, fpr = _metrics(tp, fp, tn, fn)
        passed = (
            prec >= thresholds.min_precision
            and rec >= thresholds.min_recall
            and fpr <= thresholds.max_fpr
        )
        rule_metrics.append(
            RuleEvaluationMetrics(
                rule_id=rid,
                name=cr.spec.name,
                priority=cr.spec.priority,
                mitre_techniques=cr.spec.mitre_techniques,
                tp=tp,
                fp=fp,
                tn=tn,
                fn=fn,
                precision=prec,
                recall=rec,
                f1=f1,
                fpr=fpr,
                passed=passed,
                matched_event_ids=matched_ids,
                missed_event_ids=missed_ids,
                false_positive_ids=fp_ids,
            )
        )

    o_prec, o_rec, o_f1, o_fpr = _metrics(tot_tp, tot_fp, tot_tn, tot_fn)
    passed_count = sum(1 for rm in rule_metrics if rm.passed)

    trees, lineage_alerts = build_process_trees(runtime_events)
    drift_report = analyze_behavioral_drift(baseline_events, runtime_events)

    report = SentinelReport(
        total_rules=len(rule_metrics),
        passed_rules=passed_count,
        total_events=len(runtime_events),
        overall_precision=o_prec,
        overall_recall=o_rec,
        overall_f1=o_f1,
        overall_fpr=o_fpr,
        ci_passed=(passed_count == len(rule_metrics)),
        thresholds=thresholds,
        rule_metrics=rule_metrics,
        lineage_alerts=lineage_alerts,
        process_trees=trees,
        drift_report=drift_report,
    )
    return compiled_rules, report


def export_sentinel_sarif(report: SentinelReport) -> dict[str, object]:
    """Export matched Falco rule violations and lineage alerts as SARIF v2.1.0."""
    rules_meta = []
    results = []
    for rm in report.rule_metrics:
        rules_meta.append(
            {
                "id": rm.rule_id,
                "name": rm.name,
                "shortDescription": {"text": rm.name},
                "properties": {"tags": ["runtime-security", "falco", *rm.mitre_techniques]},
            }
        )
        for ev_id in rm.matched_event_ids:
            results.append(
                {
                    "ruleId": rm.rule_id,
                    "level": "error" if rm.priority in {"CRITICAL", "ERROR"} else "warning",
                    "message": {"text": f"{rm.name} triggered on runtime event {ev_id}"},
                    "locations": [
                        {"physicalLocation": {"artifactLocation": {"uri": f"telemetry/{ev_id}"}, "region": {"startLine": 1}}}
                    ],
                }
            )
    return {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "container-runtime-sentinel",
                        "version": "0.1.0",
                        "rules": rules_meta,
                    }
                },
                "results": results,
            }
        ],
    }
