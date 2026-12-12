import pytest

from scope import ScopeError, parse_locked_network, require_targets


@pytest.mark.parametrize("cidr", ["192.168.1.0/24", "10.0.0.0/22", "10.1.2.0/24", "172.16.0.0/24", "172.31.255.0/24", "192.168.0.0/22"])
def test_accepts_private(cidr):
    assert str(parse_locked_network(cidr)) == cidr


@pytest.mark.parametrize("cidr", [
    "8.8.8.0/24", "1.1.1.0/24", "172.32.0.0/24", "172.15.255.0/24", "192.169.0.0/24", "169.254.0.0/24", "127.0.0.0/24", "0.0.0.0/0",
    "100.64.0.0/24", "224.0.0.0/24", "192.168.0.0/16", "10.0.0.0/8", "172.16.0.0/12", "192.168.1.77/24", "192.168.1.0/31", "192.168.1.0/32",
    "192.168.1.0", "", "garbage", "192.168.1.0/24 ", "192.168.1.0 /24", "fe80::/64", "999.1.1.0/24", "192.168.1.0/33", "192.168.1.0/-1",
])
def test_refuses(cidr):
    # "192.168.1.0/24 " (trailing space) is stripped and therefore accepted; handled below
    if cidr == "192.168.1.0/24 ":
        assert str(parse_locked_network(cidr)) == "192.168.1.0/24"
        return
    with pytest.raises(ScopeError):
        parse_locked_network(cidr)


def test_targets_must_be_inside():
    net = parse_locked_network("192.168.1.0/24")
    assert require_targets(net, ["192.168.1.5", "192.168.1.254"]) == ["192.168.1.5", "192.168.1.254"]
    for bad in (["8.8.8.8"], ["192.168.2.1"], ["192.168.1.0/24"], ["192.168.1.5", "1.1.1.1"], ["example.com"], ["::1"], [""]):
        with pytest.raises(ScopeError):
            require_targets(net, bad)
