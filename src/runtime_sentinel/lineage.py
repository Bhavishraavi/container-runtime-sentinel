"""Container and Linux process-tree lineage reconstruction & escape chain detector."""

from __future__ import annotations

from collections import defaultdict

from runtime_sentinel.models import LineageAlert, ProcessTreeNode, SyscallEvent

WEB_SERVER_PROCS = {
    "nginx",
    "gunicorn",
    "uvicorn",
    "node",
    "java",
    "apache2",
    "httpd",
    "php-fpm",
    "caddy",
}
SHELL_OR_STAGER_PROCS = {"sh", "bash", "dash", "zsh", "ash", "nc", "ncat", "socat", "curl", "wget"}
ESCAPE_BINARIES = {"nsenter", "unshare", "chroot", "mount", "capsh"}
ESCAPE_TARGETS = ("/proc/1/ns", "/var/run/docker.sock", "/var/run/crio", "/dev/sda", "release_agent", "/host")


def build_process_trees(
    events: list[SyscallEvent],
) -> tuple[dict[str, list[ProcessTreeNode]], list[LineageAlert]]:
    """Reconstruct per-container ppid->pid process trees and flag escape/shell lineages."""
    by_container: dict[str, dict[int, ProcessTreeNode]] = defaultdict(dict)
    events_by_proc: dict[tuple[str, int], list[SyscallEvent]] = defaultdict(list)

    for ev in events:
        cid = ev.container_id or "host"
        events_by_proc[(cid, ev.pid)].append(ev)
        node = by_container[cid].get(ev.pid)
        if node is None:
            by_container[cid][ev.pid] = ProcessTreeNode(
                pid=ev.pid,
                ppid=ev.ppid,
                proc_name=ev.proc_name,
                cmdline=ev.proc_cmdline,
                container_id=cid,
                container_image=ev.container_image,
                uid=ev.uid,
            )
        elif ev.evt_type in {"execve", "execveat"} and ev.proc_cmdline:
            node.proc_name = ev.proc_name
            node.cmdline = ev.proc_cmdline

    # Link parent -> children lists within each container.
    for cid, proc_map in by_container.items():
        for pid, node in proc_map.items():
            parent = proc_map.get(node.ppid)
            if parent and pid not in parent.children and parent.pid != pid:
                parent.children.append(pid)

    alerts: list[LineageAlert] = []
    alert_counter = 1

    def trace_ancestry(proc_map: dict[int, ProcessTreeNode], start_pid: int) -> list[ProcessTreeNode]:
        chain: list[ProcessTreeNode] = []
        seen: set[int] = set()
        curr: int | None = start_pid
        while curr is not None and curr in proc_map and curr not in seen and len(chain) < 10:
            seen.add(curr)
            n = proc_map[curr]
            chain.append(n)
            curr = n.ppid if n.ppid in proc_map else None
        chain.reverse()
        return chain

    for cid, proc_map in sorted(by_container.items()):
        for pid, node in sorted(proc_map.items()):
            ev_list = events_by_proc[(cid, pid)]
            chain = trace_ancestry(proc_map, pid)
            names_lower = [c.proc_name.lower() for c in chain]

            # 1. Server/Runtime process spawning interactive shell or downloader.
            if node.proc_name.lower() in SHELL_OR_STAGER_PROCS and any(
                ancestor in WEB_SERVER_PROCS for ancestor in names_lower[:-1]
            ):
                node.flagged = True
                node.flag_reason = "Web/application runtime spawned shell or stager binary"
                alerts.append(
                    LineageAlert(
                        alert_id=f"LIN-{alert_counter:03d}",
                        container_id=cid,
                        container_image=node.container_image,
                        severity="HIGH",
                        pattern_name="Server Runtime Spawning Shell/Stager",
                        mitre_technique="T1059.004",
                        chain_pids=[c.pid for c in chain],
                        chain_names=[c.proc_name for c in chain],
                        chain_cmdlines=[c.cmdline for c in chain],
                        event_ids=[e.event_id for e in ev_list],
                        summary=" -> ".join(c.proc_name for c in chain),
                    )
                )
                alert_counter += 1

            # 2. Container escape tool or host namespace / socket mount attempt inside container.
            cmd_lower = node.cmdline.lower()
            fd_hits = [
                e.fd_name or ""
                for e in ev_list
                if e.fd_name and any(t in e.fd_name.lower() for t in ESCAPE_TARGETS)
            ]
            if cid != "host" and (
                node.proc_name.lower() in ESCAPE_BINARIES
                or any(t in cmd_lower for t in ESCAPE_TARGETS)
                or fd_hits
            ):
                node.flagged = True
                node.flag_reason = "Container namespace or host filesystem escape vector"
                alerts.append(
                    LineageAlert(
                        alert_id=f"LIN-{alert_counter:03d}",
                        container_id=cid,
                        container_image=node.container_image,
                        severity="CRITICAL",
                        pattern_name="Container Escape Lineage Chain",
                        mitre_technique="T1611",
                        chain_pids=[c.pid for c in chain],
                        chain_names=[c.proc_name for c in chain],
                        chain_cmdlines=[c.cmdline for c in chain],
                        destination=fd_hits[0] if fd_hits else None,
                        event_ids=[e.event_id for e in ev_list],
                        summary=" -> ".join(c.proc_name for c in chain),
                    )
                )
                alert_counter += 1

            # 3. Reverse shell outbound network connect from shell/interpreter.
            outbound = [
                e
                for e in ev_list
                if e.evt_type == "connect"
                and e.fd_sip
                and not e.fd_sip.startswith(("127.", "10.", "192.168."))
            ]
            if outbound and node.proc_name.lower() in {"sh", "bash", "dash", "nc", "ncat", "socat", "python3"}:
                dest = f"{outbound[0].fd_sip}:{outbound[0].fd_sport}"
                node.flagged = True
                node.flag_reason = f"Interactive shell/interpreter outbound connect to {dest}"
                alerts.append(
                    LineageAlert(
                        alert_id=f"LIN-{alert_counter:03d}",
                        container_id=cid,
                        container_image=node.container_image,
                        severity="CRITICAL",
                        pattern_name="Reverse Shell Outbound Socket Lineage",
                        mitre_technique="T1059.004",
                        chain_pids=[c.pid for c in chain],
                        chain_names=[c.proc_name for c in chain],
                        chain_cmdlines=[c.cmdline for c in chain],
                        destination=dest,
                        event_ids=[e.event_id for e in outbound],
                        summary=f"{' -> '.join(c.proc_name for c in chain)} -> {dest}",
                    )
                )
                alert_counter += 1

            # 4. Kernel module / eBPF loading inside container or unapproved process.
            if any(e.evt_type in {"finit_module", "init_module", "bpf"} for e in ev_list) or node.proc_name.lower() in {
                "insmod",
                "modprobe",
                "bpftool",
            }:
                node.flagged = True
                node.flag_reason = "Kernel module or eBPF program load attempt"
                alerts.append(
                    LineageAlert(
                        alert_id=f"LIN-{alert_counter:03d}",
                        container_id=cid,
                        container_image=node.container_image,
                        severity="CRITICAL",
                        pattern_name="Kernel Module / eBPF Load Activity",
                        mitre_technique="T1547.006",
                        chain_pids=[c.pid for c in chain],
                        chain_names=[c.proc_name for c in chain],
                        chain_cmdlines=[c.cmdline for c in chain],
                        event_ids=[e.event_id for e in ev_list],
                        summary=" -> ".join(c.proc_name for c in chain),
                    )
                )
                alert_counter += 1

    trees = {cid: list(proc_map.values()) for cid, proc_map in sorted(by_container.items())}
    return trees, alerts
