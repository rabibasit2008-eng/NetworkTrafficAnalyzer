"""Detection thresholds and timeouts.

Every number the detectors depend on lives here, so nothing is hard-coded
inside the other modules. To change a value, create a Config with that
value overridden:

    Config(syn_burst_threshold=10)
"""

from dataclasses import dataclass


@dataclass(frozen=True)
class Config:
    """All tunable settings. The defaults match the project requirements."""

    # D1: one source sends too many new SYN attempts in a short time.
    syn_burst_threshold: int = 30          # SYN attempts ...
    syn_burst_window: float = 5.0          # ... within this many seconds

    # D2: one source receives RST replies to many of its SYN attempts.
    rst_threshold: int = 15                # SYN attempts answered by RST ...
    rst_window: float = 10.0               # ... within this many seconds

    # SYN tracker: a SYN with no RST reply is forgotten after this long.
    syn_pending_timeout: float = 3.0       # seconds

    # Flow table: a flow with no packets for this long is considered finished.
    flow_idle_timeout: float = 60.0        # seconds
    max_flows: int = 100_000               # oldest idle flows evicted beyond this
    # D3: one host sends too much traffic.
    rate_window: float = 5.0               # rolling window, seconds
    max_packets_per_sec: float = 3000      # packets per second
    max_bytes_per_sec: float = 5_000_000   # 5 MB/s, using 1 MB = 1,000,000 bytes

    # Alert episodes, evidence buffer, and DB flush cadence.
    alert_quiet_timeout: float = 30.0      # seconds of quiet before closing an episode
    evidence_packet_limit: int = 20        # max counted packets kept per alert
    flush_interval: float = 2.0            # seconds between periodic DB flushes

    def __post_init__(self) -> None:
        if self.syn_burst_threshold < 1:
            raise ValueError("syn_burst_threshold must be >= 1")
        if self.syn_burst_window < 0:
            raise ValueError("syn_burst_window must be >= 0")
        if self.rst_threshold < 1:
            raise ValueError("rst_threshold must be >= 1")
        if self.rst_window < 0:
            raise ValueError("rst_window must be >= 0")
        if self.syn_pending_timeout < 0:
            raise ValueError("syn_pending_timeout must be >= 0")
        if self.flow_idle_timeout < 0:
            raise ValueError("flow_idle_timeout must be >= 0")
        if self.max_flows < 1:
            raise ValueError("max_flows must be >= 1")
        if self.rate_window <= 0:
            raise ValueError("rate_window must be > 0")
        if self.max_packets_per_sec <= 0:
            raise ValueError("max_packets_per_sec must be > 0")
        if self.max_bytes_per_sec <= 0:
            raise ValueError("max_bytes_per_sec must be > 0")
        if self.alert_quiet_timeout < 0:
            raise ValueError("alert_quiet_timeout must be >= 0")
        if self.evidence_packet_limit < 1:
            raise ValueError("evidence_packet_limit must be >= 1")
        if self.flush_interval <= 0:
            raise ValueError("flush_interval must be > 0")


# Shared default settings, used when a module is not given its own Config.
DEFAULT_CONFIG = Config()