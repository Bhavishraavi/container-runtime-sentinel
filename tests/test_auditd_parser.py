"""Tests for raw multi-line Linux auditd correlation and hex/sockaddr decoding."""

from __future__ import annotations

from pathlib import Path

from runtime_sentinel.auditd_parser import decode_sockaddr_hex, parse_auditd_text
from runtime_sentinel.falco_engine import load_falco_rules

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_decode_sockaddr_ipv4_and_ipv6() -> None:
    ip4, port4 = decode_sockaddr_hex("0200115CC633642A0000000000000000")
    assert ip4 == "198.51.100.42"
    assert port4 == 4444

    # AF_INET6 (0A00 little-endian = 10), port 9001 (0x2329), ::1
    saddr6 = "0A002329" + "00000000" + ("00" * 15 + "01") + "00000000"
    ip6, port6 = decode_sockaddr_hex(saddr6)
    assert ip6 == "::1"
    assert port6 == 9001


def test_parse_raw_auditd_log_and_match_falco_rules() -> None:
    raw = (REPO_ROOT / "datasets" / "sample_auditd.log").read_text(encoding="utf-8")
    events = parse_auditd_text(raw, container_id="ctr-live-01", container_image="corp/nginx-gateway:1.27")
    assert len(events) == 2

    ev_escape, ev_connect = events
    assert ev_escape.evt_type == "execve"
    assert ev_escape.proc_name == "nsenter"
    assert ev_escape.fd_name == "/proc/1/ns/mnt"
    assert "--mount" in ev_escape.proc_cmdline

    assert ev_connect.evt_type == "connect"
    assert ev_connect.proc_name == "bash"
    assert ev_connect.fd_sip == "198.51.100.42"
    assert ev_connect.fd_sport == 4444

    rules = {r.spec.rule_id: r for r in load_falco_rules(REPO_ROOT / "rules")}
    assert rules["FALCO-002"].matches(ev_escape) is True
    assert rules["FALCO-003"].matches(ev_connect) is True
