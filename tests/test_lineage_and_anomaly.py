"""Tests for process lineage escape detection, JSD/PSI behavioral drift, and SARIF export."""

from __future__ import annotations

from pathlib import Path

from runtime_sentinel.runner import evaluate_sentinel_suite, export_sentinel_sarif

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_lineage_trees_and_behavioral_drift_scoring() -> None:
    _, report = evaluate_sentinel_suite(
        REPO_ROOT / "rules",
        REPO_ROOT / "datasets" / "container_baseline_audit.jsonl",
        REPO_ROOT / "datasets" / "container_attack_audit.jsonl",
    )

    assert "ctr-web-01" in report.process_trees
    assert "ctr-api-01" in report.process_trees
    assert len(report.lineage_alerts) >= 6

    pattern_names = {a.pattern_name for a in report.lineage_alerts}
    assert "Server Runtime Spawning Shell/Stager" in pattern_names
    assert "Container Escape Lineage Chain" in pattern_names
    assert "Reverse Shell Outbound Socket Lineage" in pattern_names
    assert "Kernel Module / eBPF Load Activity" in pattern_names

    drift = report.drift_report
    assert drift.drift_detected is True
    assert drift.syscall_jsd > 0.0
    assert drift.binary_jsd > 0.0
    assert len(drift.top_new_binaries) >= 4

    top_attack = [e for e in drift.top_anomalous_events if e.label == "attack"]
    assert len(top_attack) >= 5
    assert all(e.is_anomalous for e in top_attack[:5])

    sarif = export_sentinel_sarif(report)
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == 15
