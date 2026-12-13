# Container Runtime Sentinel — Linux Auditd, Falco & Drift Detector

A Linux host and container runtime security engine that parses raw multi-line **`auditd`** kernel logs (`SYSCALL`, `EXECVE`, `PATH`, `SOCKADDR`, `PROCTITLE`), compiles and evaluates **Falco YAML rules** (lists, recursive macros, safe AST parser), reconstructs **per-container process lineage trees** to detect escapes and reverse shells, and detects **behavioral baseline drift** via Jensen-Shannon Divergence (JSD), Population Stability Index (PSI), and per-event surprise scoring.

![Container Runtime Sentinel Architecture & Achievements](docs/architecture.svg)

## What Was Achieved

- **Kernel-to-Alert Correlation (`auditd_parser.py`):** Turns raw multi-line Linux `auditd` logs (`SYSCALL` + `EXECVE` + `PATH` + `SOCKADDR` + `PROCTITLE`) into structured events, decoding hex `proctitle`/argv payloads and raw IPv4/IPv6 `saddr` socket structs.
- **Zero-FP Signature Validation (`falco_engine.py`):** Evaluates 7 Falco rules (`FALCO-001`–`FALCO-007`) across 26 runtime events including realistic benign near-misses (readiness healthchecks, `sshd /etc/shadow`, `ci-builder apk`, `envoy` ServiceAccount token access), achieving **100% precision, 100% recall, and 0% FPR**.
- **Lineage + Behavioral Drift Defense-in-Depth (`lineage.py`, `anomaly.py`):** Catches **14 multi-step process lineage alerts** (`nginx -> sh -> nsenter`, outbound reverse shells, `bpf`/`insmod` kernel loads) and measures distributional drift (**Syscall JSD = 0.0784**, **Binary JSD = 0.2237**) with `-log2(P)` surprise scoring to flag unseen container binaries even without signatures.
- **CI-Ready Outputs (`runner.py`, `api.py`):** Enforces automated precision/recall/FPR gates, exports **15 SARIF v2.1.0 findings**, passes **7/7 `pytest` tests**, and serves an interactive FastAPI SVG process-tree & live `auditd` workbench.

## Key Capabilities

- **Multi-Line Linux `auditd` Correlator (`auditd_parser.py`):** Correlates split kernel log lines by `msg=audit(epoch:serial)`, decodes hex `proctitle`/argv payloads, and parses raw `saddr` IPv4/IPv6 `sockaddr` structs.
- **Falco Rule Compiler & Safe Evaluator (`falco_engine.py`):** Expands Falco `list`s and recursive `macro`s (with cycle detection) and compiles condition expressions into an executable AST with zero `eval()`.
- **Container Process-Tree Lineage (`lineage.py`):** Reconstructs `ppid -> pid` trees per container to catch web-server shell spawns (`nginx -> sh`), namespace/Docker-socket escapes (`nsenter /proc/1/ns/mnt`, `release_agent`), reverse shells (`bash`/`nc` outbound connects), and kernel/eBPF loads (`bpf`, `insmod`).
- **Statistical Behavioral Drift & Surprise Scoring (`anomaly.py`):** Learns per-image baseline distributions (`P(evt_type | image)`, `P(proc_name | image)`), computes JSD & PSI drift, and ranks zero-day behavioral outliers.
- **CI Gate, SARIF v2.1.0 & Workbench UI (`cli.py`, `api.py`, `static/index.html`):** Exports SARIF v2.1.0 reports, enforces precision/recall/FPR gates in GitHub Actions, and renders SVG process trees, drift bars, and a live raw `auditd` decoder UI.

## Quickstart

```bash
python -m venv .venv
# Windows PowerShell:
.\.venv\Scripts\Activate.ps1
# macOS / Linux:
# source .venv/bin/activate

pip install -e ".[dev]"
```

### CLI Commands

```bash
sentinel-rt scan --rules rules --baseline datasets/container_baseline_audit.jsonl --runtime datasets/container_attack_audit.jsonl --sarif-out reports/output/sentinel.sarif
sentinel-rt parse-auditd --log datasets/sample_auditd.log --rules rules
```

### Launch the Web Workbench UI

```bash
sentinel-rt serve --host 127.0.0.1 --port 8003
```

Open `http://127.0.0.1:8003` to inspect container process-tree graphs, JSD/PSI drift metrics, Falco rule scorecards, and parse raw `auditd` logs live.

### Run Automated Tests

```bash
pytest -v
```
