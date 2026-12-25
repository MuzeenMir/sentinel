"""Which addresses alerts may be sent to.

Private networks are fine: that is where most receivers are. What is not is
Sentinel's own network, with its stores and services, and this machine's own
special addresses, such as the one a cloud hands out credentials on.
"""

from __future__ import annotations

import ipaddress
import socket
import struct
from typing import Any

import requests
from urllib3.util import parse_url

_PROC = "/proc/net"


def http_host(url: str) -> str:
    """The host that would be connected to, by the HTTP client's own reading.

    Raises ValueError for an address it cannot use.
    """
    prepared = requests.PreparedRequest()
    prepared.prepare_url(url, None)
    host = parse_url(str(prepared.url)).host
    if not host:
        raise ValueError("no host")
    return host.strip("[]")


def _table(name: str) -> list[list[str]]:
    with open(f"{_PROC}/{name}", encoding="ascii") as lines:
        return [line.split() for line in lines]


def _surroundings() -> tuple[list[Any], set[Any]]:
    """The networks this container is attached to, and its default gateways."""

    def v4(value: str) -> str:
        return socket.inet_ntoa(struct.pack("=I", int(value, 16)))

    networks: list[Any] = []
    gateways: set[Any] = set()
    for row in _table("route")[1:]:
        target, gateway, mask = row[1], row[2], row[7]
        if int(gateway, 16) == 0 and int(mask, 16) != 0:
            networks.append(ipaddress.ip_network(f"{v4(target)}/{v4(mask)}"))
        elif int(gateway, 16) != 0 and int(mask, 16) == 0:
            gateways.add(ipaddress.ip_address(v4(gateway)))
    try:
        for address, _, prefix, *_ in _table("if_inet6"):
            network = (int(address, 16), int(prefix, 16))
            networks.append(ipaddress.IPv6Network(network, strict=False))
        for row in _table("ipv6_route"):
            if int(row[1], 16) == 0 and int(row[4], 16) != 0:
                gateways.add(ipaddress.IPv6Address(int(row[4], 16)))
    except FileNotFoundError:
        pass  # IPv6 is switched off
    return networks, gateways


def allowed(host: str, port: int) -> bool:
    """Whether every address ``host`` resolves to may be sent to.

    The connection is not pinned to what was checked here, so a name could still
    change in between. Only an admin can set a destination, and this is to catch
    a mistake or a stolen session, not the operator of a name server they chose.
    """
    networks, gateways = _surroundings()
    for *_, found in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM):
        address: Any = ipaddress.ip_address(found[0])
        address = getattr(address, "ipv4_mapped", None) or address
        if (
            address.is_loopback
            or address.is_link_local
            or address.is_multicast
            or address.is_unspecified
        ):
            return False
        # The gateway is this host, where a syslog server may well be running.
        if address not in gateways and any(address in n for n in networks):
            return False
    return True
