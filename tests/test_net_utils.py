"""Tests for the TCP-state and IP-classification helpers."""
import pytest

from utils.net_utils import classify_ip, map_tcp_state


@pytest.mark.parametrize(
    "code,expected",
    [
        ("1", "ESTABLISHED"),
        ("2", "SYN_SENT"),
        ("3", "SYN_RECV"),
        ("6", "TIME_WAIT"),
        ("7", "CLOSE"),
        ("10", "LISTEN"),
        ("11", "CLOSING"),
        (6, "TIME_WAIT"),
        (10, "LISTEN"),
    ],
)
def test_numeric_linux_state_codes(code, expected):
    assert map_tcp_state(code) == expected


@pytest.mark.parametrize(
    "state,expected",
    [
        ("LISTENING", "LISTEN"),
        ("LISTEN", "LISTEN"),
        ("SYN-SENT", "SYN_SENT"),
        ("TIME-WAIT", "TIME_WAIT"),
        ("FIN-WAIT-1", "FIN_WAIT1"),
        ("ESTAB", "ESTABLISHED"),
        ("CLOSEWAIT", "CLOSE_WAIT"),
        ("Listen", "LISTEN"),
        ("  estab  ", "ESTABLISHED"),
    ],
)
def test_string_state_aliases(state, expected):
    assert map_tcp_state(state) == expected


def test_unmappable_states_become_unknown():
    assert map_tcp_state(None) == "UNKNOWN"
    assert map_tcp_state("BANANA") == "UNKNOWN"
    assert map_tcp_state(999) == "UNKNOWN"


@pytest.mark.parametrize(
    "ip,expected",
    [
        ("192.168.1.10", "LAN"),
        ("10.0.0.1", "LAN"),
        ("172.16.5.4", "LAN"),
        ("127.0.0.1", "LAN"),
        ("::1", "LAN"),
        ("8.8.8.8", "WAN"),
        ("1.1.1.1", "WAN"),
        ("not-an-ip", "UNKNOWN"),
        ("", "UNKNOWN"),
    ],
)
def test_classify_ip(ip, expected):
    assert classify_ip(ip) == expected