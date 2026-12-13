"""CLI entry point for runtime syscall scanning, raw auditd parsing, and serving UI."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import uvicorn

from runtime_sentinel.auditd_parser import parse_auditd_text
from runtime_sentinel.falco_engine import load_falco_rules
from runtime_sentinel.models import GateThresholds
from runtime_sentinel.runner import evaluate_sentinel_suite, export_sentinel_sarif


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sentinel-rt",
        description="Linux Auditd & Container Runtime Escape/Anomaly Sentinel",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_scan = sub.add_parser("scan", help="Evaluate Falco rules, lineage, and behavioral drift")
    p_scan.add_argument("--rules", type=Path, default=Path("rules"))
    p_scan.add_argument("--baseline", type=Path, default=Path("datasets/container_baseline_audit.jsonl"))
    p_scan.add_argument("--runtime", type=Path, default=Path("datasets/container_attack_audit.jsonl"))
    p_scan.add_argument("--min-precision", type=float, default=0.90)
    p_scan.add_argument("--min-recall", type=float, default=0.90)
    p_scan.add_argument("--max-fpr", type=float, default=0.05)
    p_scan.add_argument("--sarif-out", type=Path, default=None)
    p_scan.add_argument("--json-out", type=Path, default=None)

    p_aud = sub.add_parser("parse-auditd", help="Parse raw multi-line Linux auditd log and match Falco rules")
    p_aud.add_argument("--log", type=Path, default=Path("datasets/sample_auditd.log"))
    p_aud.add_argument("--rules", type=Path, default=Path("rules"))
    p_aud.add_argument("--container-id", default="ctr-live-01")
    p_aud.add_argument("--image", default="corp/nginx-gateway:1.27")

    p_srv = sub.add_parser("serve", help="Run the FastAPI server and interactive workbench UI")
    p_srv.add_argument("--host", default="127.0.0.1")
    p_srv.add_argument("--port", type=int, default=8003)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command == "scan":
        thresholds = GateThresholds(
            min_precision=args.min_precision,
            min_recall=args.min_recall,
            max_fpr=args.max_fpr,
        )
        _, report = evaluate_sentinel_suite(args.rules, args.baseline, args.runtime, thresholds)
        print(
            f"Rules={report.passed_rules}/{report.total_rules} | "
            f"Precision={report.overall_precision:.2%} | Recall={report.overall_recall:.2%} | "
            f"FPR={report.overall_fpr:.2%} | LineageAlerts={len(report.lineage_alerts)} | "
            f"SyscallJSD={report.drift_report.syscall_jsd} | BinaryJSD={report.drift_report.binary_jsd} | "
            f"CI={'PASS' if report.ci_passed else 'FAIL'}"
        )
        for rm in report.rule_metrics:
            print(
                f"  [{ 'PASS' if rm.passed else 'FAIL' }] {rm.rule_id} ({rm.name}): "
                f"TP={rm.tp} FP={rm.fp} FN={rm.fn} P={rm.precision:.2%} R={rm.recall:.2%}"
            )
        if args.json_out:
            args.json_out.parent.mkdir(parents=True, exist_ok=True)
            args.json_out.write_text(report.model_dump_json(indent=2), encoding="utf-8")
        if args.sarif_out:
            args.sarif_out.parent.mkdir(parents=True, exist_ok=True)
            args.sarif_out.write_text(json.dumps(export_sentinel_sarif(report), indent=2), encoding="utf-8")
        return 0 if report.ci_passed else 2

    if args.command == "parse-auditd":
        events = parse_auditd_text(
            args.log.read_text(encoding="utf-8"),
            container_id=args.container_id,
            container_image=args.image,
        )
        rules = load_falco_rules(args.rules)
        output = []
        for ev in events:
            hits = [r.spec.rule_id for r in rules if r.matches(ev)]
            output.append({"event": ev.model_dump(), "matched_rules": hits})
        print(json.dumps(output, indent=2))
        return 0

    if args.command == "serve":
        uvicorn.run("runtime_sentinel.api:app", host=args.host, port=args.port, reload=False)
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
