"""FastAPI server exposing Falco evaluation, process lineage, drift analytics, and auditd parsing."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

from runtime_sentinel.anomaly import analyze_behavioral_drift
from runtime_sentinel.auditd_parser import load_jsonl_telemetry, parse_auditd_text
from runtime_sentinel.falco_engine import FalcoCompileError, load_falco_rules
from runtime_sentinel.lineage import build_process_trees
from runtime_sentinel.models import FalcoRuleSpec, GateThresholds, SentinelReport
from runtime_sentinel.runner import evaluate_sentinel_suite, export_sentinel_sarif

PROJECT_ROOT = Path(__file__).resolve().parents[2]
STATIC_DIR = Path(__file__).resolve().parent / "static"


def _rules_dir() -> Path:
    return Path(os.environ.get("SENTINEL_RULES_DIR", str(PROJECT_ROOT / "rules")))


def _datasets_dir() -> Path:
    return Path(os.environ.get("SENTINEL_DATASETS_DIR", str(PROJECT_ROOT / "datasets")))


class AuditdParseRequest(BaseModel):
    """Raw Linux auditd text input to correlate, score, and test against Falco rules."""

    raw_text: str = Field(..., min_length=1)
    container_id: str = "ctr-web-01"
    container_image: str = "corp/nginx-gateway:1.27"


def create_app(
    rules_dir: Path | None = None,
    datasets_dir: Path | None = None,
) -> FastAPI:
    """Create the FastAPI application for Container Runtime Sentinel."""
    r_dir = rules_dir or _rules_dir()
    d_dir = datasets_dir or _datasets_dir()

    app = FastAPI(
        title="Container Runtime Sentinel — Auditd, Falco & Drift Detector",
        version="0.1.0",
        description="Linux auditd & container runtime escape/anomaly detection with Falco rule compilation, lineage trees, and JSD/PSI drift gates.",
    )

    @app.get("/", response_class=HTMLResponse)
    def serve_dashboard() -> HTMLResponse:
        index_path = STATIC_DIR / "index.html"
        if not index_path.exists():
            raise HTTPException(status_code=404, detail="Dashboard UI not found")
        return HTMLResponse(index_path.read_text(encoding="utf-8"))

    @app.get("/api/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "rules_dir": str(r_dir), "datasets_dir": str(d_dir)}

    @app.get("/api/rules", response_model=list[FalcoRuleSpec])
    def list_rules() -> list[FalcoRuleSpec]:
        try:
            return [cr.spec for cr in load_falco_rules(r_dir)]
        except (FileNotFoundError, FalcoCompileError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/api/report", response_model=SentinelReport)
    def get_report(
        min_precision: float = Query(0.90, ge=0.0, le=1.0),
        min_recall: float = Query(0.90, ge=0.0, le=1.0),
        max_fpr: float = Query(0.05, ge=0.0, le=1.0),
    ) -> SentinelReport:
        thresholds = GateThresholds(
            min_precision=min_precision,
            min_recall=min_recall,
            max_fpr=max_fpr,
        )
        _, report = evaluate_sentinel_suite(
            r_dir,
            d_dir / "container_baseline_audit.jsonl",
            d_dir / "container_attack_audit.jsonl",
            thresholds,
        )
        return report

    @app.get("/api/sarif")
    def get_sarif() -> dict[str, Any]:
        _, report = evaluate_sentinel_suite(
            r_dir,
            d_dir / "container_baseline_audit.jsonl",
            d_dir / "container_attack_audit.jsonl",
        )
        return export_sentinel_sarif(report)

    @app.get("/api/sample-auditd")
    def get_sample_auditd() -> dict[str, str]:
        sample_path = d_dir / "sample_auditd.log"
        if not sample_path.exists():
            return {"raw_text": ""}
        return {"raw_text": sample_path.read_text(encoding="utf-8")}

    @app.post("/api/parse-auditd")
    def parse_auditd_endpoint(req: AuditdParseRequest) -> dict[str, Any]:
        events = parse_auditd_text(
            req.raw_text,
            container_id=req.container_id,
            container_image=req.container_image,
        )
        rules = load_falco_rules(r_dir)
        baseline = load_jsonl_telemetry(d_dir / "container_baseline_audit.jsonl")
        drift = analyze_behavioral_drift(baseline, events)
        _, lineage = build_process_trees(events)

        results = []
        for ev in events:
            matched = [
                {"rule_id": cr.spec.rule_id, "name": cr.spec.name, "priority": cr.spec.priority}
                for cr in rules
                if cr.matches(ev)
            ]
            results.append({"event": ev.model_dump(), "matched_rules": matched})

        return {
            "event_count": len(events),
            "events": results,
            "lineage_alerts": [a.model_dump() for a in lineage],
            "drift": drift.model_dump(),
        }

    return app


app = create_app()
