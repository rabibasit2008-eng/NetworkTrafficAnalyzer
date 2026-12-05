"""Generate human-readable explanations for alerts and network flows."""

from collections.abc import Iterable

from analyzer.flow_manager import Flow


def _format_ports(flows: Iterable[Flow], limit: int = 5) -> str:
    ports = sorted(
        {
            f.responder_port
            for f in flows
            if f.responder_port is not None
        }
    )
    if not ports:
        return "none"
    shown = ", ".join(str(p) for p in ports[:limit])
    if len(ports) > limit:
        return f"{shown} (+{len(ports) - limit} more)"
    return shown


def _format_targets(flows: Iterable[Flow], limit: int = 5) -> str:
    targets = sorted({f.responder_ip for f in flows})
    if not targets:
        return "none"
    shown = ", ".join(targets[:limit])
    if len(targets) > limit:
        return f"{shown} (+{len(targets) - limit} more)"
    return shown


def explain_syn_burst(
    src_ip: str,
    syn_count: int,
    threshold: int,
    window: float,
    flows: Iterable[Flow] = (),
    distinct_ports: int | None = None,
    distinct_hosts: int | None = None,
) -> str:
    """Explain a D1 SYN burst alert in plain English with flow evidence."""
    related = [f for f in flows if f.initiator_ip == src_ip and f.protocol == "TCP"]
    unanswered = sum(1 for f in related if f.state == "SYN_SENT")
    targets = _format_targets(related)
    ports = _format_ports(related)

    parts = [
        f"Host {src_ip} sent {syn_count} TCP SYN connection attempts within "
        f"{window:g}s (threshold: {threshold})."
    ]
    if distinct_ports is not None and distinct_hosts is not None:
        parts.append(
            f"Counted across {distinct_ports} distinct port(s) on "
            f"{distinct_hosts} destination host(s)."
        )
    if related:
        parts.append(
            f"Observed {len(related)} active TCP flow(s) from {src_ip} "
            f"({unanswered} still in SYN_SENT without handshake completion) "
            f"targeting host(s) [{targets}] on port(s) [{ports}]."
        )
    parts.append(
        "This pattern is characteristic of a TCP SYN flood or rapid port/host scan."
    )
    return " ".join(parts)


def explain_rst_flood(
    src_ip: str,
    rst_count: int,
    threshold: int,
    window: float,
    flows: Iterable[Flow] = (),
    distinct_ports: int | None = None,
    distinct_hosts: int | None = None,
) -> str:
    """Explain a D2 RST rejection alert in plain English with flow evidence."""
    related = [
        f for f in flows
        if f.initiator_ip == src_ip and f.protocol == "TCP" and f.rst_seen
    ]
    targets = _format_targets(related)
    ports = _format_ports(related)

    parts = [
        f"{rst_count} TCP SYN attempts from {src_ip} were answered with RST "
        f"packets within {window:g}s (threshold: {threshold})."
    ]
    if distinct_ports is not None and distinct_hosts is not None:
        parts.append(
            f"Rejections spanned {distinct_ports} distinct port(s) across "
            f"{distinct_hosts} destination host(s)."
        )
    if related:
        parts.append(
            f"Active reset flows target host(s) [{targets}] on closed/rejected "
            f"port(s) [{ports}]."
        )
    parts.append(
        "Receiving many RST replies to new SYNs typically indicates probing of "
        "closed ports (port scanning)."
    )
    return " ".join(parts)


def explain_high_rate(
    src_ip: str,
    packets_per_sec: float,
    bytes_per_sec: float,
    max_packets_per_sec: float,
    max_bytes_per_sec: float,
    window: float,
    flows: Iterable[Flow] = (),
) -> str:
    """Explain a D3 high packet/byte rate alert in plain English."""
    breaches = []
    if packets_per_sec > max_packets_per_sec:
        breaches.append(
            f"packet rate {packets_per_sec:.1f} pkt/s exceeded limit "
            f"{max_packets_per_sec:g} pkt/s"
        )
    if bytes_per_sec > max_bytes_per_sec:
        mbps = bytes_per_sec / 1_000_000
        max_mbps = max_bytes_per_sec / 1_000_000
        breaches.append(
            f"byte rate {mbps:.2f} MB/s exceeded limit {max_mbps:g} MB/s"
        )
    if not breaches:
        breaches.append(
            f"rate {packets_per_sec:.1f} pkt/s, {bytes_per_sec / 1_000_000:.2f} MB/s"
        )

    related = [f for f in flows if f.initiator_ip == src_ip or f.responder_ip == src_ip]
    protocols = sorted({f.service or f.protocol for f in related})

    parts = [
        f"Host {src_ip} generated excessive traffic over a {window:g}s window: "
        + " and ".join(breaches)
        + "."
    ]
    if protocols:
        parts.append(
            f"Traffic involved {', '.join(protocols)} across {len(related)} active flow(s)."
        )
    parts.append(
        "Sustained rate spikes often indicate a volumetric flood or bulk data transfer."
    )
    return " ".join(parts)


def explain_flow(flow: Flow) -> str:
    """Return a concise human-readable summary of one Flow."""
    src = (
        f"{flow.initiator_ip}:{flow.initiator_port}"
        if flow.initiator_port is not None
        else flow.initiator_ip
    )
    dst = (
        f"{flow.responder_ip}:{flow.responder_port}"
        if flow.responder_port is not None
        else flow.responder_ip
    )
    label = f"{flow.protocol}/{flow.service}" if flow.service else flow.protocol
    state_part = f", state={flow.state}" if flow.protocol == "TCP" else ""
    return (
        f"{label} {src} -> {dst}{state_part}: "
        f"{flow.packets} pkt(s) ({flow.packets_forward} fwd, {flow.packets_reverse} rev), "
        f"{flow.bytes} B over {flow.duration:.2f}s."
    )
