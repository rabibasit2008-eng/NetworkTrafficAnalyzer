import dataclasses

import pytest

from analyzer.config import DEFAULT_CONFIG, Config


def test_defaults_match_project_requirements():
    cfg = Config()
    assert cfg.syn_burst_threshold == 30
    assert cfg.syn_burst_window == 5
    assert cfg.rst_threshold == 15
    assert cfg.rst_window == 10
    assert cfg.syn_pending_timeout == 3
    assert cfg.rate_window == 5
    assert cfg.max_packets_per_sec == 3000
    assert cfg.max_bytes_per_sec == 5_000_000


def test_default_config_is_a_config_with_default_values():
    assert isinstance(DEFAULT_CONFIG, Config)
    assert DEFAULT_CONFIG == Config()


def test_one_value_can_be_overridden_without_touching_others():
    cfg = Config(syn_burst_threshold=10)
    assert cfg.syn_burst_threshold == 10
    assert cfg.syn_burst_window == 5
    assert cfg.rst_threshold == 15


def test_overriding_does_not_change_the_shared_default():
    Config(syn_burst_threshold=1)
    assert DEFAULT_CONFIG.syn_burst_threshold == 30


def test_config_cannot_be_modified_after_creation():
    cfg = Config()
    with pytest.raises(dataclasses.FrozenInstanceError):
        cfg.rst_threshold = 1

def test_flow_table_defaults():
    cfg = Config()
    assert cfg.flow_idle_timeout == 60
    assert cfg.max_flows == 100_000


@pytest.mark.parametrize(
    "kwargs",
    [
        {"syn_burst_threshold": 0},
        {"syn_burst_window": -1.0},
        {"rst_threshold": 0},
        {"rst_window": -0.1},
        {"syn_pending_timeout": -1.0},
        {"flow_idle_timeout": -1.0},
        {"max_flows": 0},
        {"rate_window": 0.0},
        {"max_packets_per_sec": 0},
        {"max_bytes_per_sec": -100},
    ],
)
def test_invalid_config_values_raise_value_error(kwargs):
    with pytest.raises(ValueError):
        Config(**kwargs)