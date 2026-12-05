"""Packet acquisition from PCAP files and live network interfaces."""

from collections.abc import Callable, Iterator
from pathlib import Path

from scapy.sendrecv import sniff
from scapy.utils import PcapReader

from analyzer.config import DEFAULT_CONFIG, Config
from analyzer.detectors import DetectorEngine
from analyzer.models import Alert, ParsedPacket
from analyzer.parser import parse_packet


def iter_pcap(path: str | Path) -> Iterator[ParsedPacket]:
    """Stream valid IPv4 ParsedPacket objects from a PCAP/PCAPNG file."""
    pcap_path = Path(path)
    if not pcap_path.is_file():
        raise FileNotFoundError(f"Capture file not found: {pcap_path}")

    with PcapReader(str(pcap_path)) as reader:
        for raw_pkt in reader:
            parsed = parse_packet(raw_pkt)
            if parsed is not None:
                yield parsed


def analyze_pcap(
    path: str | Path,
    config: Config = DEFAULT_CONFIG,
    on_packet: Callable[[ParsedPacket], None] | None = None,
    on_alert: Callable[[Alert], None] | None = None,
) -> DetectorEngine:
    """Run DetectorEngine over every usable packet in a PCAP file."""
    engine = DetectorEngine(config)
    for pkt in iter_pcap(path):
        if on_packet is not None:
            on_packet(pkt)
        for alert in engine.process_packet(pkt):
            if on_alert is not None:
                on_alert(alert)
    return engine


def sniff_live(
    on_packet: Callable[[ParsedPacket], None],
    *,
    iface: str | None = None,
    count: int = 0,
    timeout: float | None = None,
    bpf_filter: str | None = None,
    stop_filter: Callable | None = None,
) -> int:
    """Capture live packets with Scapy and forward parsed packets to `on_packet`.

    Returns the number of usable IPv4 packets delivered.
    """
    processed = 0

    def _handle(raw_pkt) -> None:
        nonlocal processed
        parsed = parse_packet(raw_pkt)
        if parsed is not None:
            processed += 1
            on_packet(parsed)

    sniff_kwargs: dict = {
        "prn": _handle,
        "store": False,
        "count": count,
    }
    if iface is not None:
        sniff_kwargs["iface"] = iface
    if timeout is not None:
        sniff_kwargs["timeout"] = timeout
    if bpf_filter is not None:
        sniff_kwargs["filter"] = bpf_filter
    if stop_filter is not None:
        sniff_kwargs["stop_filter"] = stop_filter

    sniff(**sniff_kwargs)
    return processed
