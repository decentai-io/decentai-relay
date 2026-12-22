"""A relay of several machines (docs/protocol.md, section 9): homes, tunnels held at them, visitors forwarded to them
on the peer port, and the list changing. The machines are relays on 127.0.0.1, .2 and .3, at the same ports."""

from __future__ import annotations

import asyncio
import json
import socket
from collections import Counter

import pytest

from conftest import DOMAIN, Home, ask, start_relay, until, visit, node_tls
from relay.machines import Machines, entry, homes_of, proxy_header, read_proxy_header, score


def run(coroutine):
    return asyncio.run(asyncio.wait_for(coroutine, 30))


# -- homes -------------------------------------------------------------------
def test_a_keys_homes_are_the_two_machines_with_the_highest_score():
    machines = [f"10.0.0.{number}:443" for number in range(1, 8)]
    key = "sandbox-0123456789abcdef0123456789abcdef.sandbox.decentai"
    by_score = sorted(machines, key=lambda machine: score(key, machine), reverse=True)
    assert homes_of(key, machines) == by_score[:2]
    assert homes_of(key, list(reversed(machines))) == by_score[:2]  # the list's order counts for nothing
    assert homes_of(key.upper(), machines) == by_score[:2]  # nor does case
    assert homes_of(key, ["10.0.0.1:443"]) == ["10.0.0.1:443"]  # one machine is home to every key


def test_a_changed_list_moves_only_the_keys_of_the_machines_added_or_taken_away():
    machines = [f"10.0.0.{number}:443" for number in range(1, 21)]
    keys = [f"runtime-{number:032x}.runtime.decentai" for number in range(2000)]
    before = {key: homes_of(key, machines) for key in keys}
    lost = machines[7]
    after = {key: homes_of(key, [machine for machine in machines if machine != lost]) for key in keys}
    moved = {key for key in keys if before[key] != after[key]}
    assert moved == {key for key in keys if lost in before[key]}
    assert all(set(before[key]) - {lost} <= set(after[key]) for key in moved)  # the other home stays
    spread = Counter(home for homes in before.values() for home in homes)
    assert len(spread) == 20 and max(spread.values()) < 3 * min(spread.values())


@pytest.mark.parametrize("given, written", [
    ("203.0.113.7:443", "203.0.113.7:443"), ("203.0.113.7", "203.0.113.7:443"),
    ("[2001:DB8::1]:8443", "[2001:db8::1]:8443"), ("[2001:db8::1]", "[2001:db8::1]:443"),
    ("2001:db8::1", "[2001:db8::1]:443"), ("Relay-1.Example.NET", "relay-1.example.net:443")])
def test_a_machine_is_written_as_host_and_port(given, written):
    assert entry(given, 443) == written


def test_the_list_is_given_or_resolved_from_a_name():
    async def scenario():
        given = Machines("203.0.113.9:443, 203.0.113.7", own="203.0.113.7:443")
        assert await given.read() is True and given.list == ["203.0.113.7:443", "203.0.113.9:443"]
        assert await given.read() is False  # unchanged
        assert given.is_home("any.name") is True  # two machines: both are home to every key
        resolved = Machines("localhost", own="127.0.0.1:443")
        assert await resolved.read() is True and "127.0.0.1:443" in resolved.list
        missing = Machines("machines.invalid", own="127.0.0.1:443")
        assert await missing.read() is False and missing.list == []

    run(scenario())


@pytest.mark.parametrize("visitor, said", [(("203.0.113.9", 50000), "203.0.113.9"),
                                           (("2001:db8::9", 1, 0, 0), "2001:db8::9"), (None, "?")])
def test_the_peer_ports_header_says_the_visitors_address(visitor, said):
    async def scenario():
        reader = asyncio.StreamReader()
        reader.feed_data(proxy_header(visitor) + b"\x16 the ClientHello")
        reader.feed_eof()
        assert await read_proxy_header(reader) == said
        assert await reader.read() == b"\x16 the ClientHello"  # nothing of the visitor's is taken

    run(scenario())


def test_a_connection_that_doesnt_begin_with_the_header_is_refused():
    async def scenario():
        reader = asyncio.StreamReader()
        reader.feed_data(b"\x16\x03\x01" + bytes(40))
        reader.feed_eof()
        with pytest.raises(ValueError):
            await read_proxy_header(reader)

    run(scenario())


def test_the_machines_come_from_the_environment(pki, tmp_path):
    from relay.server import Config, ConfigError

    cert, key, _ = pki.issue(DOMAIN)
    (tmp_path / "issuers").mkdir()
    base = {"RELAY_DOMAIN": "relay.example.net", "RELAY_CERT": cert, "RELAY_KEY": key,
            "RELAY_ISSUERS": str(tmp_path / "issuers")}
    one = Config.from_environment(base)
    assert (one.machines, one.machine, one.peer_port) == ("", "", 8443)
    several = Config.from_environment({**base, "RELAY_MACHINES": "relay-machines.internal",
                                       "RELAY_MACHINE": "10.0.3.7:443", "RELAY_PEER_PORT": "9443"})
    assert (several.machines, several.machine, several.peer_port) == ("relay-machines.internal", "10.0.3.7:443",
                                                                      9443)
    for wrong in ({"RELAY_MACHINES": "relay-machines.internal"}, {"RELAY_MACHINE": "10.0.3.7:443"},
                  {"RELAY_MACHINES": "a:443,b:443", "RELAY_MACHINE": "a:https"}):
        with pytest.raises(ConfigError):
            Config.from_environment({**base, **wrong})


# -- a relay of three machines ------------------------------------------------
def free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


class Machine:
    """One machine of the relay, and its address as the list writes it."""

    def __init__(self, relay, address: str):
        self.relay, self.address = relay, address
        self.host, self.port = address.rsplit(":", 1)[0], int(address.rsplit(":", 1)[1])


async def start_machines(pki, folder, count: int = 3) -> dict[str, Machine]:
    """`count` machines of one relay, by their addresses: each a relay at its own loopback address, all at the same
    public port and peer port, sharing one issuers directory."""
    public, peers = free_port(), free_port()
    addresses = [f"127.0.0.{number}:{public}" for number in range(1, count + 1)]
    machines = {}
    for address in addresses:
        relay = await start_relay(pki, folder, listen=address.split(":")[0], public_port=public, peer_port=peers,
                                  machines=",".join(addresses), machine=address)
        machines[address] = Machine(relay, address)
    return machines


async def close_all(machines: dict[str, Machine], *others) -> None:
    for other in others:
        other.close()
    for machine in machines.values():
        await machine.relay.close()


async def connect(machine: Machine, pki, node):
    """A node's control connection to one machine, at its own address, naming the relay domain."""
    return await asyncio.wait_for(asyncio.open_connection(machine.host, machine.port, ssl=node_tls(pki, node),
                                                          server_hostname=DOMAIN), 5)


def salam(node, follows: bool = True) -> dict:
    message = {"op": "salam", "v": 3, "names": [node.name]}
    if follows:
        message["follows_homes"] = True
    return message


class Follower:
    """A node that follows its homes: asks any machine, then holds a tunnel at each home it is told, answers pings,
    joins each stream at the machine whose tunnel it came on, and keeps every message it was sent."""

    def __init__(self, machines: dict[str, Machine], pki, node, home_port: int):
        self.machines, self.pki, self.node, self.home_port = machines, pki, node, home_port
        self.tunnels: dict[str, tuple] = {}
        self.told: dict[str, list[dict]] = {}
        self.tasks: list[asyncio.Task] = []

    async def start(self, first: str) -> "Follower":
        reader, writer = await connect(self.machines[first], self.pki, self.node)
        answer = await ask(reader, writer, salam(self.node))
        writer.close()
        for home in answer["homes"]:  # told them, or ready at one of them, which says them too
            await self.hold(home)
        return self

    async def hold(self, address: str) -> None:
        reader, writer = await connect(self.machines[address], self.pki, self.node)
        ready = await ask(reader, writer, salam(self.node))
        assert ready.get("op") == "ready", ready
        self.tunnels[address] = (reader, writer, ready)
        self.told[address] = []
        self.tasks.append(asyncio.ensure_future(self._serve(address, reader, writer)))

    async def _serve(self, address: str, reader, writer) -> None:
        try:
            while line := await reader.readline():
                message = json.loads(line)
                self.told[address].append(message)
                if message["op"] == "ping":
                    writer.write(b'{"op":"pong"}\n')
                elif message["op"] == "open":
                    asyncio.ensure_future(self._join(address, message["stream"]))
        except (ConnectionError, OSError):
            pass
        finally:
            self.tunnels.pop(address, None)

    async def _join(self, address: str, stream: str) -> None:
        from relay.streams import splice

        reader, writer = await connect(self.machines[address], self.pki, self.node)
        writer.write(json.dumps({"op": "join", "v": 3, "stream": stream}).encode() + b"\n")
        await writer.drain()
        home_reader, home_writer = await asyncio.open_connection("127.0.0.1", self.home_port)
        await splice(reader, writer, home_reader, home_writer)

    def close(self) -> None:
        for task in self.tasks:
            task.cancel()
        for _, writer, _ in list(self.tunnels.values()):
            writer.close()


def test_a_node_that_doesnt_follow_its_homes_is_refused(pki, acme, tmp_path):
    async def scenario():
        acme.get_pass(tmp_path, "acme")
        machines = await start_machines(pki, tmp_path)
        try:
            sandbox = acme.node("sandbox")
            for machine in machines.values():
                reader, writer = await connect(machine, pki, sandbox)
                answer = await ask(reader, writer, salam(sandbox, follows=False))
                writer.close()
                assert answer["op"] == "error" and "follows" in answer["error"]
        finally:
            await close_all(machines)

    run(scenario())


def test_a_node_is_told_its_homes_and_holds_a_tunnel_at_each(pki, acme, tmp_path):
    async def scenario():
        acme.get_pass(tmp_path, "acme")
        machines = await start_machines(pki, tmp_path)
        sandbox = acme.node("sandbox")
        homes = homes_of(sandbox.name, list(machines))
        other = next(address for address in machines if address not in homes)
        try:
            reader, writer = await connect(machines[other], pki, sandbox)
            assert await ask(reader, writer, salam(sandbox)) == {"op": "homes", "homes": homes}
            assert await reader.read() == b""  # and closed
            writer.close()
            node = await Follower(machines, pki, sandbox, 1).start(other)
            assert sorted(node.tunnels) == sorted(homes)
            assert all(ready == {"op": "ready", "homes": homes} for _, _, ready in node.tunnels.values())
            assert all(sandbox.name in machines[home].relay.control.tunnels for home in homes)
            assert sandbox.name not in machines[other].relay.control.tunnels
        finally:
            await close_all(machines, node)

    run(scenario())


def test_a_visitor_at_any_machine_reaches_the_node_through_tls_no_machine_can_read(pki, acme, tmp_path):
    async def scenario():
        acme.get_pass(tmp_path, "acme")
        machines = await start_machines(pki, tmp_path)
        sandbox = acme.node("sandbox")
        home = await Home(pki, sandbox.name).start()
        node = await Follower(machines, pki, sandbox, home.port).start(next(iter(machines)))
        try:
            for machine in machines.values():  # its homes route it themselves; the other passes it to one
                answer, der = await visit(machine.port, sandbox.name, pki, host=machine.host)
                assert answer == b"home saw: hello\n" and der == home.der
            assert len(home.received) == 3
        finally:
            await close_all(machines, node, home)

    run(scenario())


def test_a_deployments_edges_share_their_homes_and_its_address_is_reached_from_any_machine(pki, acme, tmp_path):
    async def scenario():
        acme.get_pass(tmp_path, "acme")
        machines = await start_machines(pki, tmp_path)
        homes = [await Home(pki, f"acme.{DOMAIN}").start() for _ in range(2)]
        edges = [await Follower(machines, pki, acme.node("edge"), home.port).start(next(iter(machines)))
                 for home in homes]
        try:
            shared = homes_of(f"acme.{DOMAIN}", list(machines))
            assert all(sorted(edge.tunnels) == sorted(shared) for edge in edges)
            assert all(ready == {"op": "ready", "address": f"acme.{DOMAIN}", "homes": shared}
                       for edge in edges for _, _, ready in edge.tunnels.values())
            for machine in machines.values():
                for _ in range(3):
                    answer, _ = await visit(machine.port, f"acme.{DOMAIN}", pki, host=machine.host)
                    assert answer == b"home saw: hello\n"
        finally:
            await close_all(machines, *edges, *homes)

    run(scenario())


def test_a_visitor_forwarded_to_a_home_that_holds_no_tunnel_is_forwarded_to_the_next(pki, acme, tmp_path):
    async def scenario():
        acme.get_pass(tmp_path, "acme")
        machines = await start_machines(pki, tmp_path)
        sandbox = acme.node("sandbox")
        homes = homes_of(sandbox.name, list(machines))
        other = next(address for address in machines if address not in homes)
        home = await Home(pki, sandbox.name).start()
        node = Follower(machines, pki, sandbox, home.port)
        await node.hold(homes[1])  # at its second home alone, as when the first was just lost
        try:
            answer, der = await visit(machines[other].port, sandbox.name, pki, host=machines[other].host)
            assert answer == b"home saw: hello\n" and der == home.der
        finally:
            await close_all(machines, node, home)

    run(scenario())


def test_a_name_held_nowhere_is_closed_and_a_forwarded_visitor_is_never_forwarded_again(pki, acme, tmp_path):
    async def scenario():
        acme.get_pass(tmp_path, "acme")
        machines = await start_machines(pki, tmp_path)
        nobody = acme.node("sandbox").name
        try:
            for machine in machines.values():
                with pytest.raises((ConnectionError, OSError, EOFError, asyncio.IncompleteReadError)):
                    await visit(machine.port, nobody, pki, host=machine.host)
            # straight to a home's peer port, which holds no tunnel for it: closed there, not forwarded
            first = machines[homes_of(nobody, list(machines))[0]]
            reader, writer = await asyncio.open_connection(first.host, first.relay.peer_port)
            hello = await hello_for(nobody)
            writer.write(proxy_header(("203.0.113.9", 4000)) + hello)
            await writer.drain()
            assert await asyncio.wait_for(reader.read(), 5) == b""
            writer.close()
            assert all(not machine.relay.control.pending for machine in machines.values())
        finally:
            await close_all(machines)

    run(scenario())


def test_when_the_list_changes_the_tunnels_are_told_their_homes_and_moved(pki, acme, tmp_path):
    async def scenario():
        acme.get_pass(tmp_path, "acme")
        machines = await start_machines(pki, tmp_path)
        addresses = list(machines)
        lost = addresses[0]
        moved, stays = None, None
        while moved is None or stays is None:  # a node at home on the machine that is lost, and one that isn't
            node = acme.node("sandbox")
            if lost in homes_of(node.name, addresses):
                moved = moved or node
            else:
                stays = stays or node
        nodes = [await Follower(machines, pki, node, 1).start(addresses[1]) for node in (moved, stays)]
        try:
            left = addresses[1:]
            for machine in machines.values():  # the list no longer names the first machine
                machine.relay.machines._fixed = left
            for machine in machines.values():
                await machine.relay.machines.read()
                await machine.relay.control.machines_changed()
            told = {"op": "homes", "homes": homes_of(moved.name, left)}
            await until(lambda: lost not in nodes[0].tunnels, "the lost machine closed its tunnel")
            assert told in nodes[0].told[next(address for address in homes_of(moved.name, addresses)
                                              if address != lost)]
            assert all(not messages or {message["op"] for message in messages} == {"ping"}
                       for messages in nodes[1].told.values())  # its homes didn't change: told nothing
        finally:
            await close_all(machines, *nodes)

    run(scenario())


async def hello_for(name: str) -> bytes:
    """The first bytes of a TLS connection naming `name`: its ClientHello."""
    import ssl

    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    client = ssl.create_default_context().wrap_bio(incoming, outgoing, server_hostname=name)
    try:
        client.do_handshake()
    except ssl.SSLWantReadError:
        pass
    return outgoing.read()


def test_a_name_that_no_tunnel_could_carry_is_closed_and_never_forwarded(pki, acme, tmp_path):
    async def scenario():
        acme.get_pass(tmp_path, "acme")
        machines = await start_machines(pki, tmp_path)
        forwarded = []
        for machine in machines.values():
            original = machine.relay.control.forward

            async def forward(host, *rest, original=original):
                forwarded.append(host)
                await original(host, *rest)

            machine.relay.control.forward = forward
        try:
            for machine in machines.values():
                for name in ("www.example.com", f"a.b.{DOMAIN}", f"-a.{DOMAIN}", "sandbox-1234.sandbox.decentai"):
                    with pytest.raises((ConnectionError, OSError, EOFError, asyncio.IncompleteReadError)):
                        await visit(machine.port, name, pki, host=machine.host)
            assert forwarded == []
            # A node's name, and any name at the relay, which an edge of any DecentAI with a pass may hold at
            # another machine: those are forwarded.
            nobody = acme.node("sandbox").name
            for name in (nobody, f"acme.{DOMAIN}", f"other.{DOMAIN}"):
                with pytest.raises((ConnectionError, OSError, EOFError, asyncio.IncompleteReadError)):
                    await visit(next(iter(machines.values())).port, name, pki, host="127.0.0.1")
            assert forwarded == [nobody, f"acme.{DOMAIN}", f"other.{DOMAIN}"]
        finally:
            await close_all(machines)

    run(scenario())
