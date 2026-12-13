"""Statistical behavioral baseline, Jensen-Shannon divergence, PSI drift, and event surprise scoring."""

from __future__ import annotations

from collections import Counter, defaultdict
import math

from runtime_sentinel.models import DriftReport, EventAnomalyScore, SyscallEvent

SENSITIVE_PATH_FRAGMENTS = (
    "/etc/shadow",
    "/proc/1/ns",
    "/var/run/docker.sock",
    "/var/run/secrets/kubernetes.io",
    "/root/.ssh",
    "release_agent",
)


def _smoothed_distribution(counts: Counter[str], keys: set[str], alpha: float = 0.5) -> dict[str, float]:
    total = sum(counts.get(k, 0) for k in keys) + alpha * len(keys)
    if total == 0:
        return {k: 1.0 / max(1, len(keys)) for k in keys}
    return {k: (counts.get(k, 0) + alpha) / total for k in keys}


def jensen_shannon_divergence(base_counts: Counter[str], curr_counts: Counter[str]) -> float:
    """Compute base-2 Jensen-Shannon divergence in [0.0, 1.0] between two discrete counts."""
    keys = set(base_counts) | set(curr_counts)
    if not keys:
        return 0.0
    p = _smoothed_distribution(base_counts, keys)
    q = _smoothed_distribution(curr_counts, keys)
    m = {k: 0.5 * (p[k] + q[k]) for k in keys}

    def kl(a: dict[str, float], b: dict[str, float]) -> float:
        return sum(a[k] * math.log2(a[k] / b[k]) for k in keys if a[k] > 0)

    return round(0.5 * kl(p, m) + 0.5 * kl(q, m), 4)


def population_stability_index(base_counts: Counter[str], curr_counts: Counter[str]) -> float:
    """Compute Population Stability Index (PSI) across discrete syscall categories."""
    keys = set(base_counts) | set(curr_counts)
    if not keys:
        return 0.0
    p = _smoothed_distribution(base_counts, keys)
    q = _smoothed_distribution(curr_counts, keys)
    psi = sum((q[k] - p[k]) * math.log(q[k] / p[k]) for k in keys if p[k] > 0 and q[k] > 0)
    return round(psi, 4)


def analyze_behavioral_drift(
    baseline_events: list[SyscallEvent],
    runtime_events: list[SyscallEvent],
    anomaly_threshold: float = 45.0,
    jsd_drift_threshold: float = 0.08,
) -> DriftReport:
    """Compare runtime container behavior against baseline distributions and score anomalies."""
    base_syscalls = Counter(ev.evt_type for ev in baseline_events)
    base_bins = Counter(ev.proc_name for ev in baseline_events)
    curr_syscalls = Counter(ev.evt_type for ev in runtime_events)
    curr_bins = Counter(ev.proc_name for ev in runtime_events)

    bins_by_image: dict[str, Counter[str]] = defaultdict(Counter)
    syscalls_by_image: dict[str, Counter[str]] = defaultdict(Counter)
    for ev in baseline_events:
        bins_by_image[ev.container_image][ev.proc_name] += 1
        syscalls_by_image[ev.container_image][ev.evt_type] += 1

    syscall_jsd = jensen_shannon_divergence(base_syscalls, curr_syscalls)
    binary_jsd = jensen_shannon_divergence(base_bins, curr_bins)
    syscall_psi = population_stability_index(base_syscalls, curr_syscalls)

    total_base_bins = max(1, sum(base_bins.values()))
    total_base_sc = max(1, sum(base_syscalls.values()))

    scored: list[EventAnomalyScore] = []
    for ev in runtime_events:
        reasons: list[str] = []
        img_bins = bins_by_image.get(ev.container_image, base_bins)
        img_sc = syscalls_by_image.get(ev.container_image, base_syscalls)
        img_bin_total = max(1, sum(img_bins.values()))
        img_sc_total = max(1, sum(img_sc.values()))

        p_bin = (img_bins.get(ev.proc_name, 0) + 0.5) / (img_bin_total + 0.5 * (len(img_bins) + 1))
        p_sc = (img_sc.get(ev.evt_type, 0) + 0.5) / (img_sc_total + 0.5 * (len(img_sc) + 1))

        # Information-theoretic surprise (-log2 P), capped cleanly.
        surprise = min(40.0, (-math.log2(p_bin) * 3.5) + (-math.log2(p_sc) * 2.5))

        if ev.proc_name not in img_bins:
            surprise += 25.0
            reasons.append(f"Unseen binary {ev.proc_name!r} for image {ev.container_image!r}")

        if ev.evt_type in {"bpf", "init_module", "finit_module", "setns", "unshare", "ptrace"}:
            surprise += 28.0
            reasons.append(f"Privileged/kernel syscall {ev.evt_type!r}")

        if ev.fd_name and any(frag in ev.fd_name.lower() for frag in SENSITIVE_PATH_FRAGMENTS):
            surprise += 24.0
            reasons.append(f"Sensitive target path {ev.fd_name!r}")

        if ev.evt_type == "connect" and ev.fd_sip and not ev.fd_sip.startswith(("127.", "10.", "192.168.")):
            surprise += 20.0
            reasons.append(f"External outbound connection {ev.fd_sip}:{ev.fd_sport}")

        if ev.container_privileged:
            surprise += 12.0
            reasons.append("Executed inside privileged container")

        final_score = round(min(100.0, surprise), 2)
        if not reasons and final_score >= anomaly_threshold:
            reasons.append(
                f"Low baseline frequency (bin={base_bins.get(ev.proc_name, 0)}/{total_base_bins}, "
                f"sc={base_syscalls.get(ev.evt_type, 0)}/{total_base_sc})"
            )

        scored.append(
            EventAnomalyScore(
                event_id=ev.event_id,
                container_image=ev.container_image,
                proc_name=ev.proc_name,
                evt_type=ev.evt_type,
                proc_cmdline=ev.proc_cmdline,
                label=ev.label,
                surprise_score=final_score,
                is_anomalous=final_score >= anomaly_threshold,
                reasons=reasons,
            )
        )

    scored.sort(key=lambda s: (-s.surprise_score, s.event_id))
    new_bins = [
        {"proc_name": b, "count": cnt}
        for b, cnt in curr_bins.most_common()
        if b not in base_bins
    ]
    drift_detected = syscall_jsd >= jsd_drift_threshold or binary_jsd >= jsd_drift_threshold or syscall_psi >= 0.20

    return DriftReport(
        baseline_events=len(baseline_events),
        runtime_events=len(runtime_events),
        syscall_jsd=syscall_jsd,
        binary_jsd=binary_jsd,
        syscall_psi=syscall_psi,
        drift_detected=drift_detected,
        top_new_binaries=new_bins[:10],
        top_anomalous_events=scored[:15],
    )
