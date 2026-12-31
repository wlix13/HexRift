import pytest

from hexrift.shared.xray_defaults import make_sockopt, make_udp_sockopt


@pytest.mark.parametrize(
    ("ipv6", "strategy", "prioritize_ipv6"),
    [
        (True, "UseIP", True),
        (False, "UseIPv4", False),
        (None, "UseIP", False),
    ],
)
def test_make_sockopt(ipv6: bool | None, strategy: str, prioritize_ipv6: bool) -> None:
    assert make_sockopt(ipv6) == {
        "tproxy": "off",
        "domainStrategy": strategy,
        "happyEyeballs": {
            "tryDelayMs": 150,
            "maxConcurrentTry": 2,
            "prioritizeIPv6": prioritize_ipv6,
        },
        "tcpKeepAliveInterval": 45,
        "tcpKeepAliveIdle": 45,
        "tcpWindowClamp": 0,
        "tcpcongestion": "bbr",
    }


@pytest.mark.parametrize(
    ("ipv6", "strategy"),
    [
        (True, "UseIPv6v4"),
        (False, "UseIPv4"),
    ],
)
def test_make_udp_sockopt(ipv6: bool, strategy: str) -> None:
    assert make_udp_sockopt(ipv6) == {"domainStrategy": strategy}
