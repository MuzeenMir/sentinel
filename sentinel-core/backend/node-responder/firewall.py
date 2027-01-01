"""Block an address in the host's own firewall.

Uses one nftables table that belongs to Sentinel, so nothing the operator
configured is touched and removing the table removes every trace. The forward
hook is included because traffic to containers never passes input or output.
"""

from __future__ import annotations

import ipaddress
import json
import subprocess
from typing import Callable, Union

Network = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]
TABLE = "sentinel"
_LIMIT = "limit rate over 20/second burst 40 packets"

# Widest block one approval can cause.
_MIN_PREFIX = {4: 24, 6: 64}
_IPV4_MAPPED = ipaddress.IPv6Network("::ffff:0:0/96")


class Refused(ValueError):
    """The request is understood and will not be carried out."""


def _ruleset() -> str:
    lines = [f"table inet {TABLE} {{"]
    for mode in ("blocked", "limited"):
        for version in (4, 6):
            lines.append(
                f"  set {mode}{version} {{ type ipv{version}_addr; flags interval; }}"
            )
    for chain, sides in (
        ("sentinel_in", ("saddr",)),
        ("sentinel_out", ("daddr",)),
        ("sentinel_forward", ("saddr", "daddr")),
    ):
        hook = {"sentinel_in": "input", "sentinel_out": "output"}.get(chain, "forward")
        lines.append(f"  chain {chain} {{")
        lines.append(f"    type filter hook {hook} priority -300; policy accept;")
        for side in sides:
            for version, family in ((4, "ip"), (6, "ip6")):
                lines.append(f"    {family} {side} @blocked{version} drop")
                lines.append(f"    {family} {side} @limited{version} {_LIMIT} drop")
        lines.append("  }")
    lines.append("}")
    return "\n".join(lines) + "\n"


def _run(script: str, *arguments: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["nft", *arguments],
        input=script,
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )


class Firewall:
    def __init__(self, run: Callable[..., subprocess.CompletedProcess] = _run):
        self._run = run

    def ready(self) -> bool:
        return self._run("", "list", "table", "inet", TABLE).returncode == 0

    def ensure(self) -> None:
        if not self.ready():
            self._apply(_ruleset())

    def check(self, address: str) -> Network:
        """The network meant by ``address``, unless it must not be blocked."""
        network = parse(address)
        refuse_self_harm(network, host_addresses())
        return network

    def add(self, address: str, mode: str) -> dict:
        network = self.check(address)
        self.ensure()
        self._apply(_element("add", mode, network))
        return {"address": str(network), "mode": mode}

    def remove(self, address: str, mode: str) -> dict:
        """Lift a block, even one too wide to be made. Safe to repeat, and
        after a reboot."""
        network = read(address)
        if not self.ready():
            return {"address": str(network), "removed": False}
        # Deleting a missing element is an error, so put it there first. Both
        # happen in one transaction.
        self._apply(_element("add", mode, network) + _element("delete", mode, network))
        return {"address": str(network), "removed": True}

    def _apply(self, script: str) -> None:
        result = self._run(script, "-f", "-")
        if result.returncode != 0:
            # The whole script is one transaction, so none of it took effect.
            raise Refused(f"nft: {result.stderr.strip()[:500]}")


def _element(verb: str, mode: str, network: Network) -> str:
    if mode not in ("blocked", "limited"):
        raise Refused(f"unknown mode {mode!r}")
    return f"{verb} element inet {TABLE} {mode}{network.version} {{ {network} }}\n"


def read(address: str) -> Network:
    """The network meant by ``address``, whether or not it may be blocked."""
    if "%" in address:
        # The library keeps whatever follows as text, and this ends up in a script.
        raise Refused("an address with a scope cannot be blocked")
    try:
        network = ipaddress.ip_network(address, strict=False)
    except ValueError as exc:
        raise Refused("not an IP address or network") from exc
    # Made from numbers alone, so no text from the request can reach the script.
    first, prefix = network.network_address, network.prefixlen
    if first.version == 6 and first.ipv4_mapped and prefix >= _IPV4_MAPPED.prefixlen:
        # Another way to write an IPv4 address. Blocked as IPv6 it would match
        # nothing, because the packets themselves are IPv4.
        return ipaddress.IPv4Network(
            (int(first.ipv4_mapped), prefix - _IPV4_MAPPED.prefixlen)
        )
    return type(network)((int(first), prefix))


def parse(address: str) -> Network:
    """The network meant by ``address``, if one approval may block it."""
    network = read(address)
    if network.version == 6 and network.overlaps(_IPV4_MAPPED):
        raise Refused("covers every IPv4 address, too broad for one approval")
    if network.prefixlen < _MIN_PREFIX[network.version]:
        raise Refused(
            f"wider than /{_MIN_PREFIX[network.version]}, too broad for one approval"
        )
    first = network.network_address
    if (
        first.is_loopback
        or first.is_unspecified
        or first.is_multicast
        or first.is_link_local
    ):
        raise Refused("loopback, link-local and multicast addresses cannot be blocked")
    return network


def refuse_self_harm(network: Network, own: dict[str, set[str]]) -> None:
    for kind, addresses in own.items():
        for address in addresses:
            ip = ipaddress.ip_address(address)
            if (getattr(ip, "ipv4_mapped", None) or ip) in network:
                raise Refused(f"{address} is this host's {kind}")


def host_addresses() -> dict[str, set[str]]:
    """This host's own addresses and its default gateways."""

    def query(*arguments: str) -> list[dict]:
        out = subprocess.run(
            ["ip", "-json", *arguments],
            capture_output=True,
            text=True,
            timeout=10,
            check=True,
        ).stdout
        return json.loads(out or "[]")

    own = {
        info["local"]
        for interface in query("address", "show")
        for info in interface.get("addr_info", [])
        if info.get("local")
    }
    gateways = {
        route["gateway"]
        for family in ("-4", "-6")
        for route in query(family, "route", "show", "default")
        if route.get("gateway")
    }
    return {"own address": own, "gateway": gateways, "DNS server": resolvers()}


def resolvers(path: str = "/etc/resolv.conf") -> set[str]:
    try:
        with open(path, encoding="utf-8") as f:
            words = [line.split() for line in f]
    except OSError:
        return set()
    return {w[1].split("%")[0] for w in words if len(w) > 1 and w[0] == "nameserver"}
