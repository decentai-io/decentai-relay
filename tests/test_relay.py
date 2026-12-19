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
        acme.serve(tmp_path, "acme")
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
        acme.serve(tmp_path, "acme")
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
        acme.serve(tmp_path, "acme")
        relay = await start_relay(pki, tmp_path)
        try:
            reader, writer = await control(relay, pki, None)
            assert await ask(reader, writer, {"op": "salam", "v": 2, "names": ["x"]}) == {}
            writer.close()
            assert not relay.control.tunnels
        finally:
            await relay.close()

    run(scenario())


def test_a_node_of_a_deployment_the_relay_doesnt_serve_gets_nothing(pki, acme, tmp_path):
    async def scenario():
        acme.serve(tmp_path, "acme")
        other = Deployment(tmp_path, "other")
        relay = await start_relay(pki, tmp_path)
        try:
            node = other.node("sandbox")
            reader, writer = await control(relay, pki, node)
            assert await ask(reader, writer, {"op": "salam", "v": 2, "names": [node.name]}) == {}
            writer.close()
            assert not relay.control.tunnels
        finally:
            await relay.close()

    run(scenario())


def test_a_deployment_is_served_and_taken_away_without_a_restart(pki, acme, tmp_path):
    async def scenario():
        relay = await start_relay(pki, tmp_path)
        sandbox = acme.node("sandbox")
        home = await Home(pki, sandbox.name).start()
        try:
            reader, writer = await control(relay, pki, sandbox)
            assert await ask(reader, writer, {"op": "salam", "v": 2, "names": [sandbox.name]}) == {}
            writer.close()

            acme.serve(tmp_path, "acme")
            tunnel = await Tunnel(relay, pki, sandbox, home.port).start()
            assert (await visit(relay.public_port, sandbox.name, pki))[0] == b"home saw: hello\n"

            (tmp_path / "deployments" / "acme.pem").unlink()
            relay.control.refresh()
            await until(lambda: sandbox.name not in relay.control.tunnels, "its tunnel is closed")
            # Its roots are still believed by TLS, but the relay serves it no longer.
            reader, writer = await control(relay, pki, sandbox)
            answer = await ask(reader, writer, {"op": "salam", "v": 2, "names": [sandbox.name]})
            assert answer["op"] == "error" and "serves no deployment" in answer["error"]
            writer.close()
            tunnel.close()
        finally:
            home.close()
            await relay.close()

    run(scenario())


@pytest.mark.parametrize("names", [[], ["other.sandbox.decentai"], "one", None])
def test_a_tunnel_carries_its_own_name_alone(pki, acme, tmp_path, names):
    async def scenario():
        acme.serve(tmp_path, "acme")
        relay = await start_relay(pki, tmp_path)
        sandbox = acme.node("sandbox")
        try:
            reader, writer = await control(relay, pki, sandbox)
            asked = [*names, sandbox.name] if isinstance(names, list) and names else names
            answer = await ask(reader, writer, {"op": "salam", "v": 2, "names": asked})
            assert answer["op"] == "error" and "its own name alone" in answer["error"]
            writer.close()
            assert not relay.control.tunnels
        finally:
            await relay.close()

    run(scenario())


def test_a_certificate_whose_name_isnt_its_keys_is_refused(pki, acme, tmp_path):
    """Another deployment's registrar could sign any name: the relay believes only a name that is its key's."""
    async def scenario():
        acme.serve(tmp_path, "acme")
        relay = await start_relay(pki, tmp_path)
        stolen = acme.node("sandbox").name
        thief = acme.node("sandbox", name=stolen)
        try:
            reader, writer = await control(relay, pki, thief)
            answer = await ask(reader, writer, {"op": "salam", "v": 2, "names": [stolen]})
            assert answer == {"op": "error", "error": "the certificate's name doesn't fit its key"}
            writer.close()
        finally:
            await relay.close()

    run(scenario())


@pytest.mark.parametrize("message, words", [
    ({"op": "hello", "v": 1, "name": "k3x9", "secret": "s"}, "begins with salam or join"),
    ({"op": "register", "key": ""}, "begins with salam or join"),
    ({"op": "salam", "v": 1}, "speaks version 2"),
    ({"op": "join", "stream": "s1"}, "speaks version 2"),
])
def test_what_an_older_node_says_is_refused_with_why(pki, acme, tmp_path, message, words):
    async def scenario():
        acme.serve(tmp_path, "acme")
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
        acme.serve(tmp_path, "acme")
        relay = await start_relay(pki, tmp_path)
        sandbox, other = acme.node("sandbox"), acme.node("sandbox")
        reader, writer = await control(relay, pki, sandbox)
        assert (await ask(reader, writer, {"op": "salam", "v": 2, "names": [sandbox.name]}))["op"] == "ready"
        visiting = asyncio.ensure_future(visit(relay.public_port, sandbox.name, pki))
        try:
            opened = (await asyncio.wait_for(reader.readline(), 5)).decode()
            stream = __import__("json").loads(opened)["stream"]
            join_reader, join_writer = await control(relay, pki, other)
            answer = await ask(join_reader, join_writer, {"op": "join", "v": 2, "stream": stream})
            assert answer == {"op": "error", "error": "no such stream"}
            join_writer.close()
        finally:
            visiting.cancel()
            writer.close()
            await relay.close()

    run(scenario())


def test_a_new_salam_of_the_same_node_replaces_its_tunnel(pki, acme, tmp_path):
    async def scenario():
        acme.serve(tmp_path, "acme")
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
        acme.serve(tmp_path, "acme")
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
        acme.serve(tmp_path, "acme")
        relay = await start_relay(pki, tmp_path)
        sandbox = acme.node("sandbox")
        reader, writer = await control(relay, pki, sandbox)
        try:
            assert (await ask(reader, writer, {"op": "salam", "v": 2, "names": [sandbox.name]}))["op"] == "ready"
            assert (await asyncio.wait_for(reader.readline(), 2)) == b'{"op":"ping"}\n'
            await until(lambda: sandbox.name not in relay.control.tunnels, "a silent tunnel is dropped")
        finally:
            writer.close()
            await relay.close()

    run(scenario())


def test_an_unknown_name_or_no_tunnel_is_closed_and_the_relay_carries_on(pki, acme, tmp_path):
    async def scenario():
        acme.serve(tmp_path, "acme")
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
        acme.serve(tmp_path, "acme")
        relay = await start_relay(pki, tmp_path)
        sandbox = acme.node("sandbox")
        reader, writer = await control(relay, pki, sandbox)
        try:
            assert (await ask(reader, writer, {"op": "salam", "v": 2, "names": [sandbox.name]}))["op"] == "ready"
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
    (tmp_path / "deployments").mkdir()
    config = Config.from_environment({"RELAY_DOMAIN": "Relay.Example.NET.", "RELAY_CERT": cert, "RELAY_KEY": key,
                                      "RELAY_DEPLOYMENTS": str(tmp_path / "deployments"),
                                      "RELAY_PUBLIC_PORT": "8443", "RELAY_HTTP_PORT": "8080"})
    assert (config.domain, config.public_port, config.http_port, config.deployments, config.acme) == \
        ("relay.example.net", 8443, 8080, str(tmp_path / "deployments"), "/data/acme")
    for wrong in ({}, {"RELAY_DOMAIN": "relay.example.net"},
                  {"RELAY_DOMAIN": "r.example", "RELAY_CERT": cert, "RELAY_KEY": key,
                   "RELAY_DEPLOYMENTS": str(tmp_path / "none")},
                  {"RELAY_DOMAIN": "r.example", "RELAY_CERT": cert, "RELAY_KEY": key,
                   "RELAY_DEPLOYMENTS": str(tmp_path / "deployments"), "RELAY_PUBLIC_PORT": "https"}):
        with pytest.raises(ConfigError):
            Config.from_environment(wrong)


def test_a_file_that_isnt_a_deployments_roots_is_passed_over(acme, tmp_path):
    from relay.deployments import Deployments

    folder = tmp_path / "deployments"
    folder.mkdir()
    acme.serve(tmp_path, "acme")
    acme.serve(tmp_path, "twin")  # the same roots under a second name
    acme.serve(tmp_path, "Bad_Name")
    (folder / "one.pem").write_text(acme.roots_file.read_text().split("-----END CERTIFICATE-----")[0])
    (folder / "notes.txt").write_text("not a deployment")
    deployments = Deployments(str(folder))
    assert deployments.load() is True
    assert deployments.names == {"acme"}
    assert deployments.load() is False  # nothing changed since
