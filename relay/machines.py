"""A relay of several machines: the list of them, each key's homes, and the header on the peer port
(docs/protocol.md, section 9).

Every machine serves the same relay domain. Each node's tunnels are held at its two homes, which every machine
works out the same from the list alone, so nothing is shared but the list:

    machines = Machines("203.0.113.17:443,198.51.100.4:443,192.0.2.9:443", own="192.0.2.9:443")
    await machines.read()                        True when the list changed since it was last read
    machines.homes("sandbox-3f9c….sandbox.decentai")    the two machines with the highest score, as host:port
    machines.is_home(key)                        whether this machine is one of them

A visitor that reaches a machine that holds no tunnel for its name is forwarded to a home on the peer port: a PROXY
protocol version 2 header with the visitor's address, then the visitor's bytes from its ClientHello on.
"""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import logging
import socket
import struct
from typing import Optional

log = logging.getLogger("relay")

#: How many machines a key is at home on.
HOMES = 2
#: The PROXY protocol's version 2 signature, which begins its header.
SIGNATURE = b"\r\n\r\n\x00\r\nQUIT\n"
_PROXY, _LOCAL = 0x21, 0x20  # version 2, and whether the header carries addresses
_TCP4, _TCP6 = 0x11, 0x21


def score(key: str, machine: str) -> int:
    """A machine's score for a key: the SHA-256 of both, lower-case, with a line feed between, as a number."""
    return int.from_bytes(hashlib.sha256(f"{key.lower()}\n{machine.lower()}".encode("utf-8")).digest(), "big")


def homes_of(key: str, machines: list[str]) -> list[str]:
    """The key's homes: the HOMES machines with the highest score, the highest first."""
    return sorted(machines, key=lambda machine: score(key, machine), reverse=True)[:HOMES]


def as_machine(host: str, port: int) -> str:
    """A host and a port as the list writes them: an IPv6 address in brackets."""
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


def split(machine: str) -> tuple[str, int]:
    """A machine's address as the list writes it, `host:port`, as a host and a port."""
    host, _, port = machine.rpartition(":")
    return host.strip("[]"), int(port)


def entry(given: str, port: int) -> str:
    """An entry as the list writes it, from one given with its port, or without, which is then `port`."""
    given = given.strip().lower()
    if given.startswith("["):  # an IPv6 address, in brackets, with its port or without
        host, _, rest = given[1:].partition("]")
        return as_machine(host, int(rest[1:]) if rest.startswith(":") else port)
    host, colon, number = given.rpartition(":")
    if colon and ":" not in host:  # a name or an IPv4 address, with its port
        return as_machine(host, int(number))
    return as_machine(given, port)  # a name or an IPv4 address alone, or an IPv6 address with no brackets


class Machines:
    """The relay's machines, as RELAY_MACHINES says: their addresses, `host:port` comma-separated, or a DNS name whose
    addresses they are, each at `port`. `own` is this machine's entry among them, as RELAY_MACHINE says."""

    def __init__(self, given: str, own: str, port: int = 443):
        self.given, self.own, self.port = given.strip().lower(), entry(own, port), port
        self.list: list[str] = []
        entries = [each.strip() for each in self.given.split(",") if each.strip()]
        #: The list as given, or None when it is a DNS name, which is resolved at each reading.
        self._fixed: Optional[list[str]] = None
        if len(entries) > 1 or any(":" in each for each in entries):
            self._fixed = sorted({entry(each, port) for each in entries})

    async def read(self) -> bool:
        """Reads the list again: from what was given, or by resolving the DNS name. True when it changed. A name that
        doesn't resolve leaves the list as it was, and is said in the log."""
        if self._fixed is not None:
            found = self._fixed
        else:
            try:
                infos = await asyncio.get_running_loop().getaddrinfo(self.given, self.port, type=socket.SOCK_STREAM)
            except OSError as why:
                log.warning("the relay's machines, %s, could not be resolved: %s", self.given, why)
                return False
            found = sorted({as_machine(info[4][0], self.port) for info in infos})
        if found == self.list:
            return False
        self.list = found
        if self.own not in self.list:
            log.warning("this machine, %s, isn't among the relay's machines: it is home to nobody", self.own)
        return True

    def homes(self, key: str) -> list[str]:
        """The key's homes in the list as it is now."""
        return homes_of(key, self.list)

    def is_home(self, key: str) -> bool:
        return self.own in self.homes(key)


# -- the peer port's header --------------------------------------------------
def proxy_header(visitor: Optional[tuple]) -> bytes:
    """The PROXY protocol version 2 header that says a visitor's address and port, `visitor` as a socket's peername
    gives it. One that says no address when it isn't known."""
    try:
        host, port = ipaddress.ip_address(visitor[0]), int(visitor[1])
    except (TypeError, ValueError, IndexError):
        return SIGNATURE + bytes([_LOCAL, 0]) + struct.pack("!H", 0)
    if host.version == 4:
        body = host.packed + bytes(4) + struct.pack("!HH", port, 0)
        return SIGNATURE + bytes([_PROXY, _TCP4]) + struct.pack("!H", len(body)) + body
    body = host.packed + bytes(16) + struct.pack("!HH", port, 0)
    return SIGNATURE + bytes([_PROXY, _TCP6]) + struct.pack("!H", len(body)) + body


async def read_proxy_header(reader: asyncio.StreamReader) -> str:
    """Reads a PROXY protocol version 2 header, and gives the visitor's address that it says, or '?' when it says
    none. Raises ValueError when the connection doesn't begin with one, and IncompleteReadError when it ends first."""
    head = await reader.readexactly(16)
    if head[:12] != SIGNATURE or head[12] >> 4 != 2:
        raise ValueError("the connection doesn't begin with a PROXY protocol version 2 header")
    length = struct.unpack("!H", head[14:16])[0]
    if length > 216:
        raise ValueError("the PROXY header is longer than any address")
    body = await reader.readexactly(length)
    if head[12] == _PROXY and head[13] == _TCP4 and length >= 12:
        return str(ipaddress.ip_address(body[:4]))
    if head[12] == _PROXY and head[13] == _TCP6 and length >= 36:
        return str(ipaddress.ip_address(body[:16]))
    return "?"
