"""The control protocol, version 3: newline-delimited JSON over TLS 1.3 to the relay's own name.

Every control connection shows a node's certificate, as the node shows it to the other nodes of its deployment, and
then its pass, which one of the relay's issuers signed (issuers.py, passes.py). No connection without them gets as
far as its first line.

    {"op": "salam", "v": 3, "names": ["<kind>-<id>.<kind>.decentai"], "follows_homes": true}
        -> {"op": "ready"}, the connection kept as the node's tunnel; an edge's ready also says its
           "address", <the name its pass gives>.<the relay's domain>. Of two deployments whose passes give the
           same name, the pass that began later holds it
        At a relay of several machines (machines.py), a machine that isn't one of the node's homes answers
        {"op": "homes", "homes": [...]} and closes; a home's ready says "homes" too; and a tunnel whose homes
        change is told them again, or closed when this machine is no longer one
    relay -> {"op": "open", "stream": "<id>", "host": "<sni>"} for each public connection
    {"op": "join", "v": 3, "stream": "<id>"} on a new connection, by the node that the stream was opened to,
        after which both sides are raw bytes: the relay writes the ClientHello, then splices
    {"op": "ping"} / {"op": "pong"} every 30 s; a tunnel silent for 90 s is dropped, and so is one whose
        certificate or pass ended, or whose issuer the relay no longer trusts

Anything refused is answered {"op": "error", "error": "…"} and closed. The log says who connected, who left and
what was refused; never a byte of a stream.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import random
import secrets
import ssl
import time
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Optional

from relay.issuers import NODE, Issuers, Node, Refused
from relay.passes import NAME
from relay.machines import proxy_header, split
from relay.streams import CHUNK, close, splice

if TYPE_CHECKING:
    from relay.server import Relay

log = logging.getLogger("relay")

VERSION = 3


@dataclass
class Tunnel:
    """A node's tunnel: its control connection, kept open."""
    node: Node
    writer: asyncio.StreamWriter
    peer: str
    #: The name it is routed by, which its homes are worked out from: its node's name, or an edge's address.
    key: str = ""
    #: Its homes, as the node was last told them, at a relay of several machines.
    homes: list[str] = field(default_factory=list)
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)

    async def send(self, message: dict[str, Any], seconds: float) -> None:
        async with self.lock:
            self.writer.write(encode(message))
            await asyncio.wait_for(self.writer.drain(), seconds)


@dataclass
class Pending:
    """A public connection waiting for its node's join."""
    name: str
    joined: asyncio.Future
    finished: asyncio.Future


@dataclass
class Counts:
    open: int = 0
    pending: int = 0


def encode(message: dict[str, Any]) -> bytes:
    return json.dumps(message, separators=(",", ":")).encode("utf-8") + b"\n"


def decode(line: bytes) -> Optional[dict[str, Any]]:
    """A line's JSON object, or None when it is not one."""
    try:
        message = json.loads(line.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        return None
    return message if isinstance(message, dict) else None


class Control:
    #: The longest line a control connection may send.
    LINE = 64 * 1024
    FIRST_LINE_SECONDS = 10.0
    PING_SECONDS = 30.0
    SILENT_SECONDS = 90.0
    JOIN_SECONDS = 10.0
    SEND_SECONDS = 10.0
    MAX_OPEN = 256
    MAX_PENDING = 32
    CERT_CHECK_SECONDS = 60.0
    ISSUERS_CHECK_SECONDS = 5.0

    def __init__(self, relay: "Relay"):
        self.relay = relay
        self.issuers = Issuers(relay.config.issuers, relay.config.domain)
        #: Each node's tunnel, by its own name.
        self.tunnels: dict[str, Tunnel] = {}
        #: The edges' tunnels of each deployment, by its name here and then the edge's: its address goes to one.
        self.edges: dict[str, dict[str, Tunnel]] = {}
        self.pending: dict[str, Pending] = {}
        self.counts: dict[str, Counts] = {}
        self._context: Optional[ssl.SSLContext] = None
        self._cert_stamp: tuple = ()
        self._cert_checked = 0.0
        self._issuers_checked = 0.0

    # -- TLS -------------------------------------------------------------
    def context(self) -> ssl.SSLContext:
        """The control server's TLS: TLS 1.3, the relay's own certificate, and a node's certificate required,
        leading through its pass to one of the relay's issuers. No session is resumed: each connection proves its
        node anew."""
        if self._context is None:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.minimum_version = ssl.TLSVersion.TLSv1_3
            context.load_cert_chain(self.relay.config.cert, self.relay.config.key)
            context.verify_mode = ssl.CERT_REQUIRED
            context.num_tickets = 0
            self.issuers.load()
            self.issuers.believe(context)
            self._context = context
            self._cert_stamp = self._stamp()
            self._cert_checked = self._issuers_checked = time.monotonic()
        return self._context

    def _stamp(self) -> tuple:
        config = self.relay.config
        try:
            return tuple(os.stat(path).st_mtime_ns for path in (config.cert, config.key))
        except OSError:
            return self._cert_stamp

    def refresh(self) -> None:
        """Before a control connection: reads the issuers again when their directory changed, at most once in 5
        seconds, and closes the tunnels whose pass an issuer that is gone signed; and loads the relay's certificate
        again when its files changed, at most once a minute, so that a renewal is taken without a restart."""
        if self._context is None:
            return
        now = time.monotonic()
        if now - self._issuers_checked >= self.ISSUERS_CHECK_SECONDS:
            self._issuers_checked = now
            if self.issuers.load():
                self.issuers.believe(self._context)
                for tunnel in list(self.tunnels.values()):
                    if tunnel.node.issuer not in self.issuers.names:
                        log.info("tunnel %s: closed, the issuer of its pass, %s, is no longer trusted",
                                 tunnel.node.name, tunnel.node.issuer)
                        close(tunnel.writer)
        if now - self._cert_checked < self.CERT_CHECK_SECONDS:
            return
        self._cert_checked = now
        stamp = self._stamp()
        if stamp == self._cert_stamp:
            return
        try:
            self._context.load_cert_chain(self.relay.config.cert, self.relay.config.key)
        except (OSError, ssl.SSLError) as why:
            log.warning("the relay's certificate could not be loaded again: %s", why)
            return
        self._cert_stamp = stamp
        log.info("the relay's certificate was loaded again")

    def close(self) -> None:
        for tunnel in list(self.tunnels.values()):
            close(tunnel.writer)
        self.tunnels.clear()
        self.edges.clear()

    # -- a control connection ---------------------------------------------
    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        local = writer.get_extra_info("peername")
        peer = self.relay.peers.get(local[1], "?") if local else "?"
        try:
            node = self.issuers.node_of(writer.get_extra_info("ssl_object"))
        except Refused as why:
            await self._refuse(writer, peer, str(why))
            return
        message = await self._read(reader, self.FIRST_LINE_SECONDS)
        if message is None:
            await self._refuse(writer, peer, "a control connection begins with one line of JSON", node.name)
            return
        op = message.get("op")
        if op not in ("salam", "join"):
            await self._refuse(writer, peer, "a control connection begins with salam or join", node.name)
        elif message.get("v") != VERSION:
            await self._refuse(writer, peer, f"this relay speaks version {VERSION} of the protocol", node.name)
        elif op == "salam":
            await self.salam(node, message, reader, writer, peer)
        else:
            await self.join(node, message, reader, writer, peer)

    async def _read(self, reader: asyncio.StreamReader, seconds: float) -> Optional[dict[str, Any]]:
        try:
            line = await asyncio.wait_for(reader.readline(), seconds)
        except (TimeoutError, ValueError, EOFError, OSError):
            return None
        return decode(line) if line else None

    async def _refuse(self, writer: asyncio.StreamWriter, peer: str, error: str, name: str = "") -> None:
        log.info("refused %s%s: %s", f"{name} at " if name else "", peer, error)
        writer.write(encode({"op": "error", "error": error}))
        try:
            await asyncio.wait_for(writer.drain(), self.SEND_SECONDS)
        except (TimeoutError, OSError):
            pass

    # -- salam: the tunnel -----------------------------------------------------
    def address_of(self, node: Node) -> str:
        """The deployment's public address at this relay: an edge's tunnel takes what comes for it."""
        return f"{node.deployment}.{self.relay.config.domain}"

    def key_of(self, node: Node) -> str:
        """The name that a node's tunnel is routed by: an edge's is its deployment's address, which its deployment's
        edges share, and any other node's is its own name."""
        return self.address_of(node) if node.kind == "edge" else node.name

    async def salam(self, node: Node, message: dict[str, Any], reader: asyncio.StreamReader,
                    writer: asyncio.StreamWriter, peer: str) -> None:
        if message.get("names") != [node.name]:
            await self._refuse(writer, peer, f"a node's tunnel carries its own name alone: {node.name}", node.name)
            return
        key, homes, machines = self.key_of(node), [], self.relay.machines
        if machines is not None:
            if message.get("follows_homes") is not True:
                await self._refuse(writer, peer, "this relay runs on several machines, and a node holds its tunnels "
                                   "at its homes: this one doesn't say that it follows them", node.name)
                return
            homes = machines.homes(key)
            if machines.own not in homes:
                log.info("%s at %s: told its homes, %s", node.name, peer, ", ".join(homes))
                writer.write(encode({"op": "homes", "homes": homes}))
                try:
                    await asyncio.wait_for(writer.drain(), self.SEND_SECONDS)
                except (TimeoutError, OSError):
                    pass
                return
        if node.kind == "edge" and not await self._hold_name(node, writer, peer):
            return
        tunnel = Tunnel(node, writer, peer, key, homes)
        before = self.tunnels.get(node.name)
        self.tunnels[node.name] = tunnel
        if node.kind == "edge":
            self.edges.setdefault(node.deployment, {})[node.name] = tunnel
        if before is not None:
            log.info("tunnel %s: replaced by a new connection from %s", node.name, peer)
            close(before.writer)
        log.info("tunnel %s of %s: connected from %s", node.name, node.deployment, peer)
        pinger = asyncio.ensure_future(self._ping(tunnel))
        why = "closed by the node"
        try:
            ready: dict[str, Any] = {"op": "ready"}
            if node.kind == "edge":
                ready["address"] = self.address_of(node)
            if machines is not None:
                ready["homes"] = homes
            await tunnel.send(ready, self.SEND_SECONDS)
            while True:
                left = node.ends - time.time()
                if left <= 0:
                    why = f"its {node.ended_by} ended"
                    break
                try:
                    line = await asyncio.wait_for(reader.readline(), min(self.SILENT_SECONDS, left))
                except TimeoutError:
                    why = (f"silent for {self.SILENT_SECONDS:.0f} s" if left > self.SILENT_SECONDS
                           else f"its {node.ended_by} ended")
                    break
                except ValueError:
                    why = "a line too long"
                    break
                if not line:
                    break
                message = decode(line)
                if message is None:
                    await self._refuse(writer, peer, "a line that is not a JSON object", node.name)
                    why = "a line that is not a JSON object"
                    break
                if message.get("op") == "ping":
                    await tunnel.send({"op": "pong"}, self.SEND_SECONDS)
                # pong, and anything newer than this relay knows, is only a sign of life.
        except (TimeoutError, OSError, EOFError) as failed:
            why = f"connection lost ({type(failed).__name__})"
        finally:
            pinger.cancel()
            if self.tunnels.get(node.name) is tunnel:
                del self.tunnels[node.name]
            edges = self.edges.get(node.deployment, {})
            if edges.get(node.name) is tunnel:
                del edges[node.name]
                if not edges:
                    self.edges.pop(node.deployment, None)
            log.info("tunnel %s: disconnected (%s)", node.name, why)

    async def _hold_name(self, node: Node, writer: asyncio.StreamWriter, peer: str) -> bool:
        """Whether an edge may hold its deployment's name here. A name is one DecentAI's at a time, and a DecentAI is
        the fingerprint of its roots, which its pass carries. Of two, the pass that began later holds the name, and the
        other's tunnels are closed; an edge whose pass began earlier is refused while a later one holds it."""
        held = self.edges.get(node.deployment, {})
        others = [tunnel for tunnel in held.values() if tunnel.node.roots != node.roots]
        if not others:
            return True
        if max(tunnel.node.pass_began for tunnel in others) >= node.pass_began:
            await self._refuse(writer, peer, f"the name {node.deployment} is held here by another DecentAI, whose "
                               "pass began later", node.name)
            return False
        for tunnel in others:
            log.info("tunnel %s: closed, %s is now another DecentAI's, by a pass that began later",
                     tunnel.node.name, node.deployment)
            held.pop(tunnel.node.name, None)
            if self.tunnels.get(tunnel.node.name) is tunnel:
                del self.tunnels[tunnel.node.name]
            close(tunnel.writer)
        return True

    async def machines_changed(self) -> None:
        """The relay's list of machines changed: each tunnel whose homes changed is told what they are now, and those
        that this machine is no longer home to are closed, once told."""
        machines = self.relay.machines
        for tunnel in list(self.tunnels.values()):
            homes = machines.homes(tunnel.key)
            if homes == tunnel.homes:
                continue
            tunnel.homes = homes
            try:
                await tunnel.send({"op": "homes", "homes": homes}, self.SEND_SECONDS)
            except (TimeoutError, OSError):
                pass
            if machines.own not in homes:
                log.info("tunnel %s: closed, this machine is no longer one of its homes", tunnel.node.name)
                close(tunnel.writer)

    async def _ping(self, tunnel: Tunnel) -> None:
        try:
            while True:
                await asyncio.sleep(self.PING_SECONDS)
                await tunnel.send({"op": "ping"}, self.SEND_SECONDS)
        except (TimeoutError, OSError):
            close(tunnel.writer)

    # -- streams ---------------------------------------------------------------
    def tunnel_for(self, host: str) -> Optional[Tunnel]:
        """The tunnel a server name goes to, or None: a deployment's address goes to one of its edges, picked
        at random, and a node's own name to that node."""
        suffix = "." + self.relay.config.domain
        if host.endswith(suffix):
            edges = list(self.edges.get(host[:-len(suffix)], {}).values())
            return random.choice(edges) if edges else None
        return self.tunnels.get(host)

    async def open_stream(self, host: str, raw: bytes, reader: asyncio.StreamReader,
                          writer: asyncio.StreamWriter, peer: str, forwarded: bool = False) -> None:
        """Asks the tunnel that the server name goes to to join a public connection, and splices the two when it
        does: the ClientHello first, as it was read.

        At a relay of several machines, a connection for a name that no tunnel here holds is forwarded to one of
        its homes, unless another machine `forwarded` it here already: none is forwarded twice."""
        tunnel = self.tunnel_for(host)
        if tunnel is None and self.relay.machines is not None and not forwarded and self.routable(host):
            await self.forward(host, raw, reader, writer, peer)
            return
        if tunnel is None:
            log.info("refused %s: no tunnel is connected for %s", peer, host)
            return
        name = tunnel.node.name
        counts = self.counts.setdefault(name, Counts())
        if counts.open >= self.MAX_OPEN or counts.pending >= self.MAX_PENDING:
            log.info("refused %s: %s is at its limit of streams", peer, host)
            return
        loop = asyncio.get_running_loop()
        stream = secrets.token_urlsafe(12)
        waiting = Pending(name, loop.create_future(), loop.create_future())
        self.pending[stream] = waiting
        counts.open += 1
        counts.pending += 1
        try:
            try:
                await tunnel.send({"op": "open", "stream": stream, "host": host}, self.SEND_SECONDS)
                join_reader, join_writer = await asyncio.wait_for(waiting.joined, self.JOIN_SECONDS)
            except TimeoutError:
                log.info("refused %s: %s did not join within %.0f s", peer, name, self.JOIN_SECONDS)
                return
            except OSError:
                return
            finally:
                counts.pending -= 1
                self.pending.pop(stream, None)
            join_writer.write(raw)
            await splice(reader, writer, join_reader, join_writer)
        finally:
            counts.open -= 1
            if not counts.open and not counts.pending:
                self.counts.pop(name, None)
            if not waiting.finished.done():
                waiting.finished.set_result(None)
            if not waiting.joined.done():
                waiting.joined.cancel()

    def routable(self, host: str) -> bool:
        """Whether a server name could have a tunnel: a node's own name, or an address at this relay,
        `<name>.<the relay's domain>`, which an edge of any DecentAI with a pass may hold at another machine. No
        other is forwarded to another machine."""
        suffix = "." + self.relay.config.domain
        if host.endswith(suffix):
            return NAME.match(host[:-len(suffix)]) is not None
        return NODE.match(host) is not None

    async def forward(self, host: str, raw: bytes, reader: asyncio.StreamReader, writer: asyncio.StreamWriter,
                      peer: str) -> None:
        """Forwards a visitor to one of the homes of the name it asks for, but this machine, the highest score first,
        on the peer port: a PROXY header with the visitor's address, then its ClientHello as it was read. A home
        that closes before a byte came back from it holds no tunnel either: the next is tried."""
        machines = self.relay.machines
        header = proxy_header(writer.get_extra_info("peername"))
        for home in (each for each in machines.homes(host) if each != machines.own):
            try:
                home_reader, home_writer = await asyncio.wait_for(
                    asyncio.open_connection(split(home)[0], self.relay.config.peer_port), self.SEND_SECONDS)
            except (TimeoutError, OSError) as why:
                log.info("%s couldn't be reached on the peer port: %s", home, why or type(why).__name__)
                continue
            try:
                home_writer.write(header + raw)
                await home_writer.drain()
                first = await asyncio.wait_for(home_reader.read(CHUNK), self.JOIN_SECONDS + self.SEND_SECONDS)
            except (TimeoutError, OSError):
                first = b""
            if not first:
                close(home_writer)
                continue
            try:
                writer.write(first)
                await writer.drain()
            except OSError:
                close(home_writer)
                return
            await splice(reader, writer, home_reader, home_writer)
            return
        log.info("refused %s: no tunnel is connected for %s, here or at its homes", peer, host)

    async def join(self, node: Node, message: dict[str, Any], reader: asyncio.StreamReader,
                   writer: asyncio.StreamWriter, peer: str) -> None:
        stream = message.get("stream")
        waiting = self.pending.get(stream) if isinstance(stream, str) else None
        if waiting is None or waiting.name != node.name or waiting.joined.done():
            await self._refuse(writer, peer, "no such stream", node.name)
            return
        del self.pending[stream]
        waiting.joined.set_result((reader, writer))
        # The public side splices this connection and closes it.
        await waiting.finished
