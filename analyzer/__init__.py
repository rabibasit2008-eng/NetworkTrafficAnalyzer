"""Network traffic analyzer core package."""

from analyzer.capture import analyze_pcap, iter_pcap, sniff_live
from analyzer.config import DEFAULT_CONFIG, Config
from analyzer.detectors import DetectorEngine
from analyzer.explainer import (
    explain_flow,
    explain_high_rate,
    explain_rst_flood,
    explain_syn_burst,
)
from analyzer.flow_manager import Flow, FlowManager, make_flow_key
from analyzer.models import Alert, ParsedPacket
from analyzer.parser import parse_packet
from analyzer.rates import RateTracker
from analyzer.syn_tracker import SynTracker

__all__ = [
    "Alert",
    "Config",
    "DEFAULT_CONFIG",
    "DetectorEngine",
    "Flow",
    "FlowManager",
    "ParsedPacket",
    "RateTracker",
    "SynTracker",
    "analyze_pcap",
    "explain_flow",
    "explain_high_rate",
    "explain_rst_flood",
    "explain_syn_burst",
    "iter_pcap",
    "make_flow_key",
    "parse_packet",
    "sniff_live",
]
