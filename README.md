# Container Runtime Sentinel — Linux Auditd, Falco & Drift Detector

A Linux host and container runtime security engine that parses raw multi-line **`auditd`** kernel logs (`SYSCALL`, `EXECVE`, `PATH`, `SOCKADDR`, `PROCTITLE`), compiles and evaluates **Falco YAML rules** (lists, recursive macros, safe AST parser), reconstructs **per-container process lineage trees** to detect escapes and reverse shells, and detects **behavioral baseline drift** via Jensen-Shannon Divergence (JSD), Population Stability Index (PSI), and per-event surprise scoring.

## Architecture

![Container Runtime Sentinel Architecture](docs/architecture.svg)

## Key Capabilities

- **Multi-Line Linux `auditd` Correlator (`auditd_parser.py`):** Correlates split kernel log lines (`SYSCALL`, `EXECVE`, `PATH`, `SOCKADDR`, `PROCTITLE`) by `msg=audit(epoch:serial)`, decodes hex `proctitle`/argv payloads, and parses raw `saddr` IPv4/IPv6 `sockaddr` structs.
- **Falco Rule Compiler & Safe Evaluator (`falco_engine.py`):** Expands Falco `list`s and recursive `macro`s (with cycle detection) and compiles condition expressions into an executable AST with zero `eval()`, achieving **100% precision, 100% recall, and 0% FPR** across 7 rules (`FALCO-001`–`FALCO-007`) and realistic benign near-misses.
- **Container Process-Tree Lineage (`lineage.py`):** Reconstructs `ppid -> pid` trees per container to catch **14 multi-step kill-chain alerts** across web-server shell spawns (`nginx -> sh`), namespace/Docker-socket escapes (`nsenter /proc/1/ns/mnt`, `release_agent`), reverse shells, and kernel/eBPF loads (`bpf`, `insmod`).
- **Statistical Behavioral Drift & Surprise Scoring (`anomaly.py`):** Learns per-image baseline distributions (`P(evt_type | image)`, `P(proc_name | image)`), measures distributional drift (**Syscall JSD = 0.0784**, **Binary JSD = 0.2237**), and ranks zero-day outliers via `-log2(P)` surprise scoring.
- **CI Gate, SARIF v2.1.0 & Workbench UI (`cli.py`, `api.py`, `static/index.html`):** Exports **15 SARIF v2.1.0 results**, enforces precision/recall/FPR gates in GitHub Actions (**7/7 `pytest` tests**), and serves an interactive SVG process-tree & live `auditd` workbench.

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
