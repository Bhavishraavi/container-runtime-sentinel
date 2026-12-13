"""Tests for Falco YAML compilation, macro/list expansion, and benign exclusions."""

from __future__ import annotations

from pathlib import Path

import pytest

from runtime_sentinel.falco_engine import FalcoCompileError, load_falco_rules
from runtime_sentinel.models import GateThresholds
from runtime_sentinel.runner import evaluate_sentinel_suite

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_full_falco_suite_achieves_zero_fp_and_passes_ci() -> None:
    rules, report = evaluate_sentinel_suite(
        REPO_ROOT / "rules",
        REPO_ROOT / "datasets" / "container_baseline_audit.jsonl",
        REPO_ROOT / "datasets" / "container_attack_audit.jsonl",
        GateThresholds(min_precision=0.90, min_recall=0.90, max_fpr=0.05),
    )
    assert len(rules) == 7
    assert report.total_rules == 7
    assert report.passed_rules == 7
    assert report.ci_passed is True
    assert report.overall_precision == 1.0
    assert report.overall_recall == 1.0
    assert report.overall_fpr == 0.0


def test_cyclic_macro_raises_compile_error(tmp_path: Path) -> None:
    (tmp_path / "bad.yml").write_text(
        """
- macro: loop_a
  condition: loop_b and evt.type = execve
- macro: loop_b
  condition: loop_a
- rule: Bad Rule
  id: BAD-001
  condition: loop_a
  priority: HIGH
""",
        encoding="utf-8",
    )
    with pytest.raises(FalcoCompileError, match="Cyclic macro"):
        load_falco_rules(tmp_path)
