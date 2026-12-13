"""Linux auditd multi-line log parser, hex/sockaddr decoder, and JSONL loader."""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timezone
import ipaddress
import json
from pathlib import Path
import re

from runtime_sentinel.models import SyscallEvent

AUDIT_LINE_RE = re.compile(
    r"^type=(?P<rtype>[A-Z0-9_]+)\s+msg=audit\((?P<epoch>[0-9.]+):(?P<serial>\d+)\):\s*(?P<body>.*)$"
)
KV_TOKEN_RE = re.compile(r'([A-Za-z0-9_]+)=("[^"]*"|\S+)')

X86_64_SYSCALLS: dict[int, str] = {
    2: "open",
    41: "socket",
    42: "connect",
    56: "clone",
    57: "fork",
    59: "execve",
    101: "ptrace",
    105: "setuid",
    106: "setgid",
    175: "init_module",
    257: "openat",
    272: "unshare",
    308: "setns",
    313: "finit_module",
    321: "bpf",
    322: "execveat",
}


def decode_auditd_value(raw: str) -> str:
    """Decode quoted strings or hex-encoded auditd values (e.g., proctitle/argv)."""
    if len(raw) >= 2 and raw.startswith('"') and raw.endswith('"'):
        return raw[1:-1]
    if raw == "(null)":
        return ""
    if len(raw) >= 2 and len(raw) % 2 == 0 and all(c in "0123456789abcdefABCDEF" for c in raw):
        try:
            decoded = bytes.fromhex(raw).replace(b"\x00", b" ").decode("utf-8", errors="replace").strip()
            if decoded and all(32 <= ord(ch) < 127 or ch.isspace() for ch in decoded):
                return decoded
        except ValueError:
            pass
    return raw


def decode_sockaddr_hex(saddr_hex: str) -> tuple[str | None, int | None]:
    """Decode Linux struct sockaddr_in / sockaddr_in6 hex from auditd type=SOCKADDR."""
    cleaned = saddr_hex.strip()
    if len(cleaned) < 16:
        return None, None
    try:
        raw = bytes.fromhex(cleaned)
    except ValueError:
        return None, None

    family = int.from_bytes(raw[0:2], byteorder="little")
    if family == 2 and len(raw) >= 8:  # AF_INET
        port = int.from_bytes(raw[2:4], byteorder="big")
        ip_str = str(ipaddress.IPv4Address(raw[4:8]))
        return ip_str, port
    if family == 10 and len(raw) >= 24:  # AF_INET6
        port = int.from_bytes(raw[2:4], byteorder="big")
        ip_str = str(ipaddress.IPv6Address(raw[8:24]))
        return ip_str, port
    return None, None


def _parse_kv(body: str) -> dict[str, str]:
    return {m.group(1): m.group(2) for m in KV_TOKEN_RE.finditer(body)}


def parse_auditd_text(
    raw_text: str,
    container_id: str = "host",
    container_image: str = "linux-host",
) -> list[SyscallEvent]:
    """Correlate multi-line raw Linux auditd records by audit serial into SyscallEvents."""
    grouped: dict[str, dict[str, object]] = defaultdict(
        lambda: {"epoch": 0.0, "records": defaultdict(list)}
    )

    for line in raw_text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        match = AUDIT_LINE_RE.match(stripped)
        if not match:
            continue
        serial = match.group("serial")
        grouped[serial]["epoch"] = float(match.group("epoch"))
        records = grouped[serial]["records"]
        assert isinstance(records, defaultdict)
        records[match.group("rtype")].append(_parse_kv(match.group("body")))

    events: list[SyscallEvent] = []
    for serial, bucket in sorted(grouped.items(), key=lambda kv: (kv[1]["epoch"], int(kv[0]))):
        records = bucket["records"]
        assert isinstance(records, defaultdict)
        syscall_list = records.get("SYSCALL", [])
        if not syscall_list:
            continue
        sc = syscall_list[0]
        epoch = float(bucket["epoch"])  # type: ignore[arg-type]
        ts = datetime.fromtimestamp(epoch, tz=timezone.utc).isoformat()

        sc_nr = int(sc["syscall"]) if sc.get("syscall", "").isdigit() else None
        evt_type = X86_64_SYSCALLS.get(sc_nr, f"syscall_{sc_nr}") if sc_nr is not None else "unknown"

        pid = int(sc["pid"]) if sc.get("pid", "").isdigit() else 0
        ppid = int(sc["ppid"]) if sc.get("ppid", "").isdigit() else 0
        uid = int(sc["uid"]) if sc.get("uid", "").isdigit() else 0
        comm = decode_auditd_value(sc.get("comm", ""))
        exe = decode_auditd_value(sc.get("exe", ""))
        audit_key = decode_auditd_value(sc.get("key", ""))

        cmdline = ""
        execve_list = records.get("EXECVE", [])
        if execve_list:
            ex = execve_list[0]
            arg_keys = sorted(
                (k for k in ex if k.startswith("a") and k[1:].isdigit()),
                key=lambda k: int(k[1:]),
            )
            cmdline = " ".join(decode_auditd_value(ex[k]) for k in arg_keys).strip()

        if not cmdline and records.get("PROCTITLE"):
            pt = records["PROCTITLE"][0].get("proctitle", "")
            cmdline = decode_auditd_value(pt)

        cwd = ""
        if records.get("CWD"):
            cwd = decode_auditd_value(records["CWD"][0].get("cwd", ""))

        fd_name: str | None = None
        for p_rec in records.get("PATH", []):
            name_val = decode_auditd_value(p_rec.get("name", ""))
            if name_val and (not fd_name or p_rec.get("item") == "0"):
                fd_name = name_val

        fd_sip: str | None = None
        fd_sport: int | None = None
        if records.get("SOCKADDR"):
            saddr_raw = records["SOCKADDR"][0].get("saddr", "")
            fd_sip, fd_sport = decode_sockaddr_hex(saddr_raw)

        events.append(
            SyscallEvent(
                event_id=f"audit-{serial}",
                timestamp=ts,
                label="benign",
                evt_type=evt_type,
                syscall_nr=sc_nr,
                pid=pid,
                ppid=ppid,
                uid=uid,
                proc_name=comm or (Path(exe).name if exe else "unknown"),
                proc_exe=exe,
                proc_cmdline=cmdline or comm,
                cwd=cwd,
                fd_name=fd_name,
                fd_sip=fd_sip,
                fd_sport=fd_sport,
                container_id=container_id,
                container_image=container_image,
                audit_key=audit_key,
            )
        )
    return events


def load_jsonl_telemetry(path: Path) -> list[SyscallEvent]:
    """Load normalized container/syscall events from a JSONL file."""
    if not path.exists():
        raise FileNotFoundError(f"Telemetry file not found: {path}")
    events: list[SyscallEvent] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        events.append(SyscallEvent.model_validate(json.loads(stripped)))
    return events
