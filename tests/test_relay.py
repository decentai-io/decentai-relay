"""The relay end to end: visitors, the relay, nodes of throwaway deployments, and a TLS server at home behind each."""

from __future__ import annotations

import asyncio

import pytest

from conftest import DOMAIN, Deployment, Home, Tunnel, ask, control, start_relay, until, visit


def run(coroutine):
    return asyncio.run(asyncio.wait_for(coroutine, 30))


async def closed_quickly(port: int, sni: str, pki) -> bool:
    """Whether a TLS client naming ``sni`` is closed without a handshake."""
    try:
        await visit(port, sni, pki)
    except (ConnectionError, OSError, EOFError, asyncio.IncompleteReadError):
        return True
    return False


def test_a_visitor_reaches_a_node_by_its_name_through_tls_the_relay_cannot_read(pki, acme, tmp_path):
    async def scenario():
        acme.get_pass(tmp_path, "acme")
        relay = await start_relay(pki, tmp_path)
        sandbox = acme.node("sandbox")
        home = await Home(pki, sandbox.name).start()
        tunnel = await Tunnel(relay, pki, sandbox, home.port).start()
        try:
            assert tunnel.ready == {"op": "ready"}  # no address: only an edge has one
            answer, der = await visit(relay.public_port, sandbox.name, pki)
            assert answer == b"home saw: hello\n"
            assert der == home.der  # the certificate came from home: TLS ended there, not at the relay
            assert home.received == [b"hello\n"]
        finally:
            tunnel.close()
            home.close()
            await relay.close()

    run(scenario())


def test_an_edge_is_given_its_deployments_address_and_takes_what_comes_for_it(pki, acme, tmp_path):
    async def scenario():
        acme.get_pass(tmp_path, "acme")
        relay = await start_relay(pki, tmp_path)
        homes = [await Home(pki, f"acme.{DOMAIN}").start() for _ in range(2)]
        edges = [await Tunnel(relay, pki, acme.node("edge"), home.port).start() for home in homes]
        try:
            assert [edge.ready for edge in edges] == [{"op": "ready", "address": f"acme.{DOMAIN}"}] * 2
            for _ in range(12):  # each visitor goes to one of the two edges
                answer, _ = await visit(relay.public_port, f"acme.{DOMAIN}", pki)
                assert answer == b"home saw: hello\n"
            assert all(home.received for home in homes)
            edges[0].close()
            await until(lambda: len(relay.control.edges.get("acme", {})) == 1, "the first edge is gone")
            answer, der = await visit(relay.public_port, f"acme.{DOMAIN}", pki)
            assert answer == b"home saw: hello\n" and der == homes[1].der
        finally:
            for edge in edges:
                edge.close()
            for home in homes:
                home.close()
            await relay.close()

    run(scenario())


def test_a_connection_without_a_node_certificate_gets_nothing(pki, acme, tmp_path):
    async def scenario():
        acme.get_pass(tmp_path, "acme")
        relay = await start_relay(pki, tmp_path)
        try:
            reader, writer = await control(relay, pki, None)
            assert await ask(reader, writer, {"op": "salam", "v": 3, "names": ["x"]}) == {}
            writer.close()
            assert not relay.control.tunnels
        finally:
            await relay.close()

    run(scenario())


def test_a_node_without_a_pass_gets_nothing(pki, acme, tmp_path):
    async def scenario():
        acme.get_pass(tmp_path, "acme")
        other = Deployment(tmp_path, "other")  # no pass
        relay = await start_relay(pki, tmp_path)
        try:
            node = other.node("sandbox")
            reader, writer = await control(relay, pki, node)
            assert await ask(reader, writer, {"op": "salam", "v": 3, "names": [node.name]}) == {}
            writer.close()
            assert not relay.control.tunnels
        finally:
            await relay.close()

    run(scenario())


def test_an_issuer_is_trusted_and_taken_away_without_a_restart(pki, acme, tmp_path):
    async def scenario():
        relay = await start_relay(pki, tmp_path)
        acme.get_pass(tmp_path, "acme")
        sandbox = acme.node("sandbox")
        home = await Home(pki, sandbox.name).start()
        trusted = tmp_path / "issuers" / "issuer.pem"
        kept = trusted.read_bytes()
        try:
            tunnel = await Tunnel(relay, pki, sandbox, home.port).start()
            assert (await visit(relay.public_port, sandbox.name, pki))[0] == b"home saw: hello\n"

            trusted.unlink()
            relay.control.refresh()
            await until(lambda: sandbox.name not in relay.control.tunnels, "its tunnel is closed")
            # TLS still believes the issuer, but the relay trusts it no longer.
            reader, writer = await control(relay, pki, sandbox)
            answer = await ask(reader, writer, {"op": "salam", "v": 3, "names": [sandbox.name]})
            assert answer == {"op": "error", "error": "this relay no longer trusts the issuer of that pass"}
            writer.close()
            tunnel.close()

            trusted.write_bytes(kept)  # and back: its nodes are let in again
            relay.control.refresh()
            tunnel = await Tunnel(relay, pki, sandbox, home.port).start()
            assert (await visit(relay.public_port, sandbox.name, pki))[0] == b"home saw: hello\n"
            tunnel.close()
        finally:
            home.close()
            await relay.close()

    run(scenario())


@pytest.mark.parametrize("names", [[], ["other.sandbox.decentai"], "one", None])
def test_a_tunnel_carries_its_own_name_alone(pki, acme, tmp_path, names):
    async def scenario():
        acme.get_pass(tmp_path, "acme")
        relay = await start_relay(pki, tmp_path)
        sandbox = acme.node("sandbox")
        try:
            reader, writer = await control(relay, pki, sandbox)
            asked = [*names, sandbox.name] if isinstance(names, list) and names else names
            answer = await ask(reader, writer, {"op": "salam", "v": 3, "names": asked})
            assert answer["op"] == "error" and "its own name alone" in answer["error"]
            writer.close()
            assert not relay.control.tunnels
        finally:
            await relay.close()

    run(scenario())


def test_a_certificate_whose_name_isnt_its_keys_is_refused(pki, acme, tmp_path):
    """Another deployment's registrar could sign any name: the relay believes only a name that is its key's."""
    async def scenario():
        acme.get_pass(tmp_path, "acme")
        relay = await start_relay(pki, tmp_path)
        stolen = acme.node("sandbox").name
        thief = acme.node("sandbox", name=stolen)
        try:
            reader, writer = await control(relay, pki, thief)
            answer = await ask(reader, writer, {"op": "salam", "v": 3, "names": [stolen]})
            assert answer == {"op": "error", "error": "the certificate's name doesn't fit its key"}
            writer.close()
        finally:
            await relay.close()

    run(scenario())


@pytest.mark.parametrize("pool", ["acme", "eu-west-1", "7", "p" * 50])
def test_a_node_of_a_pool_is_reached_by_its_own_name_alone(pki, acme, tmp_path, pool):
    async def scenario():
        acme.get_pass(tmp_path, "acme")
        relay = await start_relay(pki, tmp_path)
        pool_name = f"{pool}.pool.sandbox.decentai"
        sandbox = acme.node("sandbox", more=(pool_name,))
        home = await Home(pki, sandbox.name).start()
        tunnel = await Tunnel(relay, pki, sandbox, home.port).start()
        try:
            assert tunnel.ready == {"op": "ready"}
            answer, der = await visit(relay.public_port, sandbox.name, pki)
            assert answer == b"home saw: hello\n" and der == home.der
            assert list(relay.control.tunnels) == [sandbox.name]
            assert await closed_quickly(relay.public_port, pool_name, pki)  # nothing is routed by a pool's name
        finally:
            tunnel.close()
            home.close()
            await relay.close()

    run(scenario())


@pytest.mark.parametrize("more", [
    ("acme.pool.runtime.decentai",),  # another kind's pool, beside the kind that the certificate names
    ("acme.pool.sandbox.decentai", "other.pool.sandbox.decentai"),  # two pools
    ("sandbox.decentai",),  # its kind twice
    ("pool.sandbox.decentai",),  # a pool with no name
    ("a.b.pool.sandbox.decentai",),
    ("p" * 51 + ".pool.sandbox.decentai",),
    ("acme.sandbox.decentai",),  # neither a node's name nor a pool's
    ("runtime.decentai",),  # two kinds
])
def test_a_certificate_with_any_other_name_is_refused(pki, acme, tmp_path, more):
    async def scenario():
        acme.get_pass(tmp_path, "acme")
        relay = await start_relay(pki, tmp_path)
        node = acme.node("sandbox", more=more)
        try:
            reader, writer = await control(relay, pki, node)
            answer = await ask(reader, writer, {"op": "salam", "v": 3, "names": [node.name]})
            assert answer["op"] == "error" and "isn't a node's" in answer["error"]
            writer.close()
            assert not relay.control.tunnels
        finally:
            await relay.close()

    run(scenario())


@pytest.mark.parametrize("message, words", [
    ({"op": "hello", "v": 1, "name": "k3x9", "secret": "s"}, "begins with salam or join"),
    ({"op": "register", "key": ""}, "begins with salam or join"),
    ({"op": "salam", "v": 1}, "speaks version 3"),
    ({"op": "salam", "v": 2, "names": []}, "speaks version 3"),
    ({"op": "join", "stream": "s1"}, "speaks version 3"),
])
def test_what_an_older_node_says_is_refused_with_why(pki, acme, tmp_path, message, words):
    async def scenario():
        acme.get_pass(tmp_path, "acme")
        relay = await start_relay(pki, tmp_path)
        try:
            reader, writer = await control(relay, pki, acme.node("sandbox"))
            answer = await ask(reader, writer, message)
            assert answer["op"] == "error" and words in answer["error"]
            writer.close()
        finally:
            await relay.close()

    run(scenario())


def test_only_the_node_a_stream_was_opened_to_may_join_it(pki, acme, tmp_path):
    async def scenario():
        acme.get_pass(tmp_path, "acme")
        relay = await start_relay(pki, tmp_path)
        sandbox, other = acme.node("sandbox"), acme.node("sandbox")
        reader, writer = await control(relay, pki, sandbox)
        assert (await ask(reader, writer, {"op": "salam", "v": 3, "names": [sandbox.name]}))["op"] == "ready"
        visiting = asyncio.ensure_future(visit(relay.public_port, sandbox.name, pki))
        try:
            opened = (await asyncio.wait_for(reader.readline(), 5)).decode()
            stream = __import__("json").loads(opened)["stream"]
            join_reader, join_writer = await control(relay, pki, other)
            answer = await ask(join_reader, join_writer, {"op": "join", "v": 3, "stream": stream})
            assert answer == {"op": "error", "error": "no such stream"}
            join_writer.close()
        finally:
            visiting.cancel()
            writer.close()
            await relay.close()

    run(scenario())


def test_a_new_salam_of_the_same_node_replaces_its_tunnel(pki, acme, tmp_path):
    async def scenario():
        acme.get_pass(tmp_path, "acme")
        relay = await start_relay(pki, tmp_path)
        sandbox = acme.node("sandbox")
        home = await Home(pki, sandbox.name).start()
        first = await Tunnel(relay, pki, sandbox, home.port).start()
        second = await Tunnel(relay, pki, sandbox, home.port).start()
        try:
            await until(lambda: first.task.done(), "the first tunnel is closed")
            assert (await visit(relay.public_port, sandbox.name, pki))[0] == b"home saw: hello\n"
        finally:
            first.close()
            second.close()
            home.close()
            await relay.close()

    run(scenario())


def test_a_tunnel_is_closed_when_its_certificate_ends(pki, acme, tmp_path):
    async def scenario():
        acme.get_pass(tmp_path, "acme")
        relay = await start_relay(pki, tmp_path)
        sandbox = acme.node("sandbox", seconds=3)
        home = await Home(pki, sandbox.name).start()
        tunnel = await Tunnel(relay, pki, sandbox, home.port).start()
        try:
            await until(lambda: sandbox.name not in relay.control.tunnels, "the tunnel is closed", 8)
        finally:
            tunnel.close()
            home.close()
            await relay.close()

    run(scenario())


def test_the_relay_pings_and_drops_a_silent_tunnel(pki, acme, tmp_path, monkeypatch):
    from relay.control import Control

    monkeypatch.setattr(Control, "PING_SECONDS", 0.2)
    monkeypatch.setattr(Control, "SILENT_SECONDS", 0.6)

    async def scenario():
        acme.get_pass(tmp_path, "acme")
        relay = await start_relay(pki, tmp_path)
        sandbox = acme.node("sandbox")
        reader, writer = await control(relay, pki, sandbox)
        try:
            assert (await ask(reader, writer, {"op": "salam", "v": 3, "names": [sandbox.name]}))["op"] == "ready"
            assert (await asyncio.wait_for(reader.readline(), 2)) == b'{"op":"ping"}\n'
            await until(lambda: sandbox.name not in relay.control.tunnels, "a silent tunnel is dropped")
        finally:
            writer.close()
            await relay.close()

    run(scenario())


def test_an_unknown_name_or_no_tunnel_is_closed_and_the_relay_carries_on(pki, acme, tmp_path):
    async def scenario():
        acme.get_pass(tmp_path, "acme")
        relay = await start_relay(pki, tmp_path)
        try:
            assert await closed_quickly(relay.public_port, "nobody.example.org", pki)
            assert await closed_quickly(relay.public_port, f"acme.{DOMAIN}", pki)  # no edge connected
            assert await closed_quickly(relay.public_port, acme.node("sandbox").name, pki)
            reader, writer = await asyncio.open_connection("127.0.0.1", relay.public_port)
            writer.write(b"GET / HTTP/1.1\r\n\r\n")  # not TLS at all
            await writer.drain()
            assert await asyncio.wait_for(reader.read(), 5) == b""
            writer.close()
        finally:
            await relay.close()

    run(scenario())


def test_a_join_not_made_in_time_closes_the_visitor(pki, acme, tmp_path, monkeypatch):
    from relay.control import Control

    monkeypatch.setattr(Control, "JOIN_SECONDS", 0.3)

    async def scenario():
        acme.get_pass(tmp_path, "acme")
        relay = await start_relay(pki, tmp_path)
        sandbox = acme.node("sandbox")
        reader, writer = await control(relay, pki, sandbox)
        try:
            assert (await ask(reader, writer, {"op": "salam", "v": 3, "names": [sandbox.name]}))["op"] == "ready"
            assert await closed_quickly(relay.public_port, sandbox.name, pki)
            assert not relay.control.pending
        finally:
            writer.close()
            await relay.close()

    run(scenario())


def test_port_80_sends_to_https_and_serves_the_relays_own_challenges(pki, tmp_path):
    challenge = tmp_path / "acme" / ".well-known" / "acme-challenge"
    challenge.mkdir(parents=True)
    (challenge / "tok-en_1").write_text("tok-en_1.thumbprint")

    async def get(port: int, target: str, host: str) -> bytes:
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        writer.write(f"GET {target} HTTP/1.1\r\nHost: {host}\r\n\r\n".encode())
        await writer.drain()
        answer = await asyncio.wait_for(reader.read(), 5)
        writer.close()
        return answer

    async def scenario():
        relay = await start_relay(pki, tmp_path)
        try:
            answer = await get(relay.http_port, "/app?x=1", "acme.localhost:80")
            assert answer.startswith(b"HTTP/1.1 301")
            assert b"Location: https://acme.localhost/app?x=1\r\n" in answer
            answer = await get(relay.http_port, "/.well-known/acme-challenge/tok-en_1", DOMAIN)
            assert answer.startswith(b"HTTP/1.1 200") and answer.endswith(b"tok-en_1.thumbprint")
            answer = await get(relay.http_port, "/.well-known/acme-challenge/tok-en_1", "acme.localhost")
            assert answer.startswith(b"HTTP/1.1 301")
            answer = await get(relay.http_port, "/.well-known/acme-challenge/../../x", DOMAIN)
            assert answer.startswith(b"HTTP/1.1 404")
            answer = await get(relay.http_port, "/", "bad host\r\nX: y")
            assert answer.startswith(b"HTTP/1.1 400")
        finally:
            await relay.close()

    run(scenario())


def test_the_configuration_comes_from_the_environment(pki, tmp_path):
    from relay.server import Config, ConfigError

    cert, key, _ = pki.issue(DOMAIN)
    (tmp_path / "issuers").mkdir()
    config = Config.from_environment({"RELAY_DOMAIN": "Relay.Example.NET.", "RELAY_CERT": cert, "RELAY_KEY": key,
                                      "RELAY_ISSUERS": str(tmp_path / "issuers"),
                                      "RELAY_PUBLIC_PORT": "8443", "RELAY_HTTP_PORT": "8080"})
    assert (config.domain, config.public_port, config.http_port, config.issuers, config.acme) == \
        ("relay.example.net", 8443, 8080, str(tmp_path / "issuers"), "/data/acme")
    for wrong in ({}, {"RELAY_DOMAIN": "relay.example.net"},
                  {"RELAY_DOMAIN": "r.example", "RELAY_CERT": cert, "RELAY_KEY": key,
                   "RELAY_ISSUERS": str(tmp_path / "none")},
                  {"RELAY_DOMAIN": "r.example", "RELAY_CERT": cert, "RELAY_KEY": key,
                   "RELAY_ISSUERS": str(tmp_path / "issuers"), "RELAY_PUBLIC_PORT": "https"}):
        with pytest.raises(ConfigError):
            Config.from_environment(wrong)


def test_a_file_that_isnt_an_issuer_of_this_relay_is_passed_over(acme, tmp_path):
    from cryptography.hazmat.primitives.serialization import Encoding

    from relay.issuers import Issuers
    from relay.passes import make_issuer

    folder = tmp_path / "issuers"
    folder.mkdir()
    ours, _ = make_issuer(DOMAIN)
    (folder / "ours.pem").write_bytes(ours)
    (folder / "another-relays.pem").write_bytes(make_issuer("relay.example.net")[0])
    (folder / "two.pem").write_bytes(ours + make_issuer(DOMAIN)[0])
    (folder / "a-root.pem").write_bytes(acme.roots[0].public_bytes(Encoding.PEM))  # an authority, but no issuer
    (folder / "broken.pem").write_text("not a certificate")
    (folder / "notes.txt").write_bytes(make_issuer(DOMAIN)[0])  # not a .pem
    issuers = Issuers(str(folder), DOMAIN)
    assert issuers.load() is True
    assert issuers.names == {"ours.pem"}
    assert issuers.load() is False  # nothing changed since
