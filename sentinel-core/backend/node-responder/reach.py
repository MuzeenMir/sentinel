"""What an action would affect, looked up without changing anything.

For the person about to approve it. It is how things are at this moment, so a freeze
may reach a little more or less. Nothing here may be relied on to allow an action: the
action checks everything again.

Which process holds a socket can only be seen for processes of root, because this
service is not given the right to look into those of other users. For those it follows
from the owner of the socket, if everything that user runs is affected. Otherwise it is
said that it cannot be told.
"""

from __future__ import annotations

import ipaddress
import math
import sys
import time
from collections import Counter
from typing import Iterable, Iterator, NamedTuple

from firewall import Network
from processes import ProcessControl, ProcessTable

# Others wait for this service while it looks.
_TIME = 2.0
_MAX_TABLE = 8_000_000
_SHOWN = 20
_ESTABLISHED, _LISTEN, _UNCONNECTED = "01", "0A", "07"
# Above these, programs are given any free port to ask from.
_FIRST_EPHEMERAL = 32768


class Socket(NamedTuple):
    protocol: str
    state: str
    port: int
    remote: ipaddress.IPv4Address | ipaddress.IPv6Address
    remote_port: int
    uid: int
    inode: str


def of_process(control: ProcessControl, pid: int, seen_at: float) -> dict:
    """What freezing ``pid`` would pause, and the ports that would fall silent."""
    table = control.table
    table.deadline = time.monotonic() + _TIME
    try:
        members = control.would_freeze(pid, seen_at)
        names = Counter(table.name(p.pid) for p in members)
        ports, unclear = _served(table, [p.pid for p in members])
        return {
            "kind": "process",
            "process_count": len(members),
            "programs": [
                {"name": name, "count": count}
                for name, count in names.most_common(_SHOWN)
            ],
            "ports": [
                {"protocol": protocol, "port": port} for protocol, port in sorted(ports)
            ][:_SHOWN],
            "ports_unclear": unclear,
            "incomplete": table.late(),
        }
    finally:
        table.deadline = math.inf


def of_address(table: ProcessTable, network: Network) -> dict:
    """The connections with ``network`` that are open on this host or in a container."""
    table.deadline = time.monotonic() + _TIME
    try:
        found: Counter[tuple[bool, int]] = Counter()
        for pid in _network_namespaces(table, table.all()).values():
            sockets = list(_sockets(table, pid, ("tcp", "tcp6")))
            served = {s.port for s in sockets if s.state == _LISTEN}
            for s in sockets:
                if s.state == _ESTABLISHED and s.remote in network:
                    incoming = s.port in served
                    found[incoming, s.port if incoming else s.remote_port] += 1
        return {
            "kind": "address",
            "connection_count": sum(found.values()),
            "connections": [
                {"incoming": incoming, "port": port, "count": count}
                for (incoming, port), count in found.most_common(_SHOWN)
            ],
            "incomplete": table.late(),
        }
    finally:
        table.deadline = math.inf


def _served(table: ProcessTable, pids: list[int]) -> tuple[set[tuple[str, int]], bool]:
    """The (protocol, port) that ``pids`` serve, and whether they may serve more."""
    held: set[str] = set()
    hidden: set[int] = set()  # those that cannot be looked into
    for pid in pids:
        if table.late():
            break
        try:
            held |= table.socket_inodes(pid)
        except PermissionError:
            hidden.add(pid)
        except OSError:
            continue  # it has gone
    users = {_user(table, pid) for pid in hidden} - {None}
    others = {
        _user(table, pid) for pid in table.all() if users and pid not in pids
    } & users
    ports: set[tuple[str, int]] = set()
    unclear = False
    for network, pid in _network_namespaces(table, pids).items():
        for s in _sockets(table, pid, ("tcp", "tcp6", "udp", "udp6")):
            serves = s.state == _LISTEN or (
                s.state == _UNCONNECTED
                and s.protocol == "udp"
                and s.port < _FIRST_EPHEMERAL
            )
            owner = (network, s.uid)
            if not serves:
                continue
            # All that the user runs there is among these, so this is as well.
            if s.inode in held or (owner in users and owner not in others):
                ports.add((s.protocol, s.port))
            elif owner in users:
                unclear = True
    return ports, unclear


def _user(table: ProcessTable, pid: int) -> tuple[str, int] | None:
    """Whose process it is, within its network. Root owns too much to tell by."""
    try:
        uid = table.owner(pid)
    except OSError:
        return None
    return (table.network(pid), uid) if uid else None


def _network_namespaces(table: ProcessTable, pids: Iterable[int]) -> dict[str, int]:
    """Each network that ``pids`` are in, and one of them to see it through."""
    found: dict[str, int] = {}
    for pid in pids:
        if table.late():
            break
        if name := table.network(pid):
            found.setdefault(name, pid)
    return found


def _sockets(table: ProcessTable, pid: int, kinds: tuple[str, ...]) -> Iterator[Socket]:
    for kind in kinds:
        if table.late():
            return
        try:
            text = table.sockets(pid, kind, _MAX_TABLE)
        except OSError:
            continue
        for line in text.splitlines()[1:]:
            fields = line.split()
            if len(fields) < 10:
                continue  # cut off by the limit
            _, port = _endpoint(fields[1])
            remote, remote_port = _endpoint(fields[2])
            yield Socket(
                kind.removesuffix("6"), fields[3], port, remote, remote_port,
                int(fields[7]), fields[9],
            )  # fmt: skip


def _endpoint(
    text: str,
) -> tuple[ipaddress.IPv4Address | ipaddress.IPv6Address, int]:
    """The kernel writes an address as 32-bit words in the byte order of the host."""
    address, port = text.split(":")
    words = bytes.fromhex(address)
    raw = b"".join(
        int.from_bytes(words[i : i + 4], "big").to_bytes(4, sys.byteorder)
        for i in range(0, len(words), 4)
    )
    ip = ipaddress.ip_address(raw)
    return getattr(ip, "ipv4_mapped", None) or ip, int(port, 16)
