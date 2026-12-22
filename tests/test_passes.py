"""Passes: the issuer and what it signs, the command line that makes them, and what the relay lets in by them, end to
end (docs/protocol.md, section 2)."""

from __future__ import annotations

import asyncio
import os
from datetime import datetime, timedelta, timezone

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization

from conftest import DOMAIN, Deployment, Home, Tunnel, ask, control, issuer_of, start_relay, until, visit
from relay import passes
from relay.passes import domain_of, fingerprint_of, issue, make_issuer, read_pass


def run(coroutine):
    return asyncio.run(asyncio.wait_for(coroutine, 30))


def certificates(text) -> list[x509.Certificate]:
    return x509.load_pem_x509_certificates(text.encode() if isinstance(text, str) else text)


def extension(certificate: x509.Certificate, kind):
    return certificate.extensions.get_extension_for_class(kind)


def later(monkeypatch, by: timedelta) -> None:
    """Has the passes made from now on be made as if `by` from now (earlier, when it is negative)."""
    real = passes._now
    monkeypatch.setattr(passes, "_now", lambda: real() + by)


# -- the issuer -----------------------------------------------------------------
def test_an_issuer_signs_certificates_alone_for_its_relay_and_the_nodes():
    text, key = make_issuer("Relay.Example.NET.")
    issuer = certificates(text)[0]
    assert issuer.subject == issuer.issuer
    assert issuer.subject.rfc4514_string() == "CN=relay.example.net pass issuer"
    authority = extension(issuer, x509.BasicConstraints)
    assert authority.critical and authority.value.ca and authority.value.path_length == 2
    usage = extension(issuer, x509.KeyUsage)
    assert usage.critical and usage.value.key_cert_sign and not usage.value.digital_signature
    constraints = extension(issuer, x509.NameConstraints)
    assert constraints.critical
    assert [name.value for name in constraints.value.permitted_subtrees] == ["relay.example.net", "decentai"]
    assert timedelta(days=3650) <= issuer.not_valid_after_utc - issuer.not_valid_before_utc <= timedelta(days=3655)
    assert domain_of(issuer) == "relay.example.net"
    private = serialization.load_pem_private_key(key, None)
    assert private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw) == \
        issuer.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    issuer.verify_directly_issued_by(issuer)


@pytest.mark.parametrize("domain, years", [("", 10), ("relay .example.net", 10), ("-relay.example.net", 10),
                                           ("relay.example.net", 0), ("relay.example.net", 31)])
def test_an_issuer_needs_a_relays_domain_and_a_life_of_1_to_30_years(domain, years):
    with pytest.raises(ValueError):
        make_issuer(domain, years)


# -- a pass ---------------------------------------------------------------------
def test_a_pass_is_each_root_as_the_issuer_certified_it_under_one_name(acme, tmp_path):
    issuer_text, key = issuer_of(tmp_path)
    issuer = certificates(issuer_text)[0]
    given = certificates(acme.get_pass(tmp_path, "acme"))
    assert len(given) == 2
    for each, root in zip(given, acme.roots):
        assert each.subject == root.subject  # so that the signing certificate's issuer finds it
        assert each.public_key() == root.public_key()
        assert extension(each, x509.SubjectKeyIdentifier).value == extension(root, x509.SubjectKeyIdentifier).value
        assert each.issuer == issuer.subject
        assert extension(each, x509.AuthorityKeyIdentifier).value.key_identifier == \
            extension(issuer, x509.SubjectKeyIdentifier).value.digest
        each.verify_directly_issued_by(issuer)
        authority = extension(each, x509.BasicConstraints)
        assert authority.critical and authority.value.ca and authority.value.path_length == 1
        assert extension(each, x509.KeyUsage).value.key_cert_sign
        names = extension(each, x509.SubjectAlternativeName).value
        assert names.get_values_for_type(x509.DNSName) == [f"acme.{DOMAIN}"]
        assert names.get_values_for_type(x509.UniformResourceIdentifier) == \
            [f"decentai:roots:{fingerprint_of(acme.roots)}"]
        constraints = extension(each, x509.NameConstraints)
        assert constraints.critical and [name.value for name in constraints.value.permitted_subtrees] == ["decentai"]
        assert timedelta(days=365) <= each.not_valid_after_utc - each.not_valid_before_utc <= timedelta(days=365,
                                                                                                          minutes=1)
    assert (given[0].not_valid_before_utc, given[0].not_valid_after_utc) == \
        (given[1].not_valid_before_utc, given[1].not_valid_after_utc)  # issued together
    read = read_pass(given[0].public_bytes(serialization.Encoding.DER), DOMAIN)
    assert read.name == "acme" and read.ends == given[0].not_valid_after_utc.timestamp()
    assert read.roots == fingerprint_of(list(reversed(acme.roots)))  # the roots' order changes nothing


def test_a_pass_never_outlasts_its_issuer(acme, tmp_path):
    issuer, key = make_issuer(DOMAIN, years=1)
    given = certificates(issue(issuer, key, acme.roots_file.read_bytes(), "acme", days=3000))
    assert given[0].not_valid_after_utc == certificates(issuer)[0].not_valid_after_utc


@pytest.mark.parametrize("name", ["Acme_1", "a.b", "-acme", "acme-", "x" * 64, ""])
def test_a_name_is_one_label_of_a_hosts_name(acme, tmp_path, name):
    with pytest.raises(ValueError, match="isn't a name"):
        issue(*issuer_of(tmp_path), acme.roots_file.read_bytes(), name)


def test_what_isnt_right_gets_no_pass(acme, tmp_path):
    issuer, key = issuer_of(tmp_path)
    roots = acme.roots_file.read_bytes()
    pem = serialization.Encoding.PEM
    one, two = (root.public_bytes(pem) for root in acme.roots)
    wrong = [
        (issuer, key, roots, "acme", 0, "from 1 to 3,660 days"),
        (issuer, key, roots, "acme", 3661, "from 1 to 3,660 days"),
        (issuer, make_issuer(DOMAIN)[1], roots, "acme", 365, "isn't the key of that issuer's certificate"),
        (issuer, b"not a key", roots, "acme", 365, "isn't a private key"),
        (b"not a certificate", key, roots, "acme", 365, "isn't a certificate"),
        (one, key, roots, "acme", 365, "isn't the key of that issuer's certificate"),
        (issuer, key, one, "acme", 365, "two different certificates"),
        (issuer, key, one + one, "acme", 365, "two different certificates"),
        (issuer, key, one + two + one, "acme", 365, "two different certificates"),
        (issuer, key, b"garbage", "acme", 365, "aren't certificates"),
        (issuer, key, acme.signing.public_bytes(pem) + one, "acme", 365, "its own two authorities"),
    ]
    for given in wrong:
        with pytest.raises(ValueError, match=given[-1]):
            issue(*given[:-1])


def test_a_pass_that_names_no_address_of_this_relay_is_read_as_none(acme, tmp_path):
    given = certificates(acme.get_pass(tmp_path, "acme"))[0].public_bytes(serialization.Encoding.DER)
    with pytest.raises(ValueError, match="one address at this relay"):
        read_pass(given, "relay.example.net")
    with pytest.raises(ValueError, match="one address at this relay"):
        read_pass(acme.roots[0].public_bytes(serialization.Encoding.DER), DOMAIN)  # no name at all


# -- the command line -------------------------------------------------------------
def test_the_command_line_makes_an_issuer_once_and_prints_passes(acme, tmp_path, monkeypatch, capsys):
    from relay.__main__ import main

    monkeypatch.chdir(tmp_path)
    assert main(["issuer", "--domain", "relay.example.net"]) == 0
    assert (tmp_path / "issuer.pem").exists() and (tmp_path / "issuer-key.pem").exists()
    if os.name == "posix":
        assert (tmp_path / "issuer-key.pem").stat().st_mode & 0o777 == 0o600
    made = (tmp_path / "issuer-key.pem").read_bytes()
    assert main(["issuer", "--domain", "relay.example.net"]) == 1  # never over an issuer that is there
    assert (tmp_path / "issuer-key.pem").read_bytes() == made
    capsys.readouterr()
    assert main(["pass", "--roots", str(acme.roots_file), "--name", "acme", "--days", "30"]) == 0
    printed = certificates(capsys.readouterr().out)
    assert len(printed) == 2
    assert extension(printed[0], x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName) == \
        ["acme.relay.example.net"]
    assert main(["pass", "--roots", str(acme.roots_file), "--name", "Acme_1"]) == 1
    assert "No pass: 'acme_1' isn't a name" in capsys.readouterr().err
    assert main(["pass", "--roots", str(tmp_path / "missing.pem"), "--name", "acme"]) == 1
    assert "couldn't be read" in capsys.readouterr().err


# -- what the relay lets in --------------------------------------------------------
async def refused(relay, pki, node) -> bool:
    """Whether the relay's TLS refuses the node outright: no answer to its salam, and no tunnel."""
    reader, writer = await control(relay, pki, node)
    answer = await ask(reader, writer, {"op": "salam", "v": 3, "names": [node.name]})
    writer.close()
    return answer == {} and node.name not in relay.control.tunnels


def test_a_tunnel_is_closed_when_its_pass_ends(pki, acme, tmp_path, monkeypatch):
    async def scenario():
        relay = await start_relay(pki, tmp_path)
        later(monkeypatch, timedelta(seconds=3) - timedelta(days=1))
        acme.get_pass(tmp_path, "acme", days=1)  # ends in 3 seconds; the node's certificate in a day
        sandbox = acme.node("sandbox")
        home = await Home(pki, sandbox.name).start()
        tunnel = await Tunnel(relay, pki, sandbox, home.port).start()
        try:
            assert relay.control.tunnels[sandbox.name].node.ended_by == "pass"
            await until(lambda: sandbox.name not in relay.control.tunnels, "the tunnel is closed", 8)
        finally:
            tunnel.close()
            home.close()
            await relay.close()

    run(scenario())


def test_an_ended_pass_gets_nothing(pki, acme, tmp_path, monkeypatch):
    async def scenario():
        relay = await start_relay(pki, tmp_path)
        later(monkeypatch, -timedelta(days=2))
        acme.get_pass(tmp_path, "acme", days=1)
        try:
            assert await refused(relay, pki, acme.node("sandbox"))
        finally:
            await relay.close()

    run(scenario())


def test_a_pass_for_another_decentais_roots_gets_nothing(pki, acme, tmp_path):
    async def scenario():
        relay = await start_relay(pki, tmp_path)
        acme.pass_text = Deployment(tmp_path, "other").get_pass(tmp_path, "acme")
        try:
            assert await refused(relay, pki, acme.node("sandbox"))
        finally:
            await relay.close()

    run(scenario())


def test_a_pass_must_certify_the_root_that_signed_the_node(pki, acme, tmp_path):
    async def scenario():
        relay = await start_relay(pki, tmp_path)
        whole = acme.get_pass(tmp_path, "acme")
        end = "-----END CERTIFICATE-----\n"
        first, second = (part + end for part in whole.split(end)[:2])
        try:
            acme.pass_text = second  # its backup root's alone, for a node under its first
            assert await refused(relay, pki, acme.node("sandbox"))
            acme.pass_text = first  # and the other way round
            assert await refused(relay, pki, acme.node("sandbox", root=1))
        finally:
            await relay.close()

    run(scenario())


def test_a_pass_from_an_issuer_the_relay_doesnt_trust_gets_nothing(pki, acme, tmp_path):
    async def scenario():
        relay = await start_relay(pki, tmp_path)
        acme.pass_text = issue(*make_issuer(DOMAIN), acme.roots_file.read_bytes(), "acme")
        try:
            assert await refused(relay, pki, acme.node("sandbox"))
        finally:
            await relay.close()

    run(scenario())


def test_a_pass_for_another_relays_name_breaks_the_issuers_constraints(pki, acme, tmp_path, monkeypatch):
    """Whoever holds an issuer's key can sign a pass for any name; TLS refuses a name outside the issuer's own."""
    async def scenario():
        relay = await start_relay(pki, tmp_path)
        monkeypatch.setattr(passes, "domain_of", lambda certificate: "relay.example.net")
        acme.get_pass(tmp_path, "acme")  # by the trusted issuer, for acme.relay.example.net
        try:
            assert await refused(relay, pki, acme.node("sandbox"))
        finally:
            await relay.close()

    run(scenario())


def test_of_two_decentais_given_one_name_the_later_pass_holds_it(pki, acme, tmp_path, monkeypatch):
    async def scenario():
        relay = await start_relay(pki, tmp_path)
        other = Deployment(tmp_path, "other")
        later(monkeypatch, -timedelta(hours=1))
        acme.get_pass(tmp_path, "shop")
        monkeypatch.undo()
        other.get_pass(tmp_path, "shop")  # an hour later: the operator gave the name to another DecentAI
        acme_home, other_home = [await Home(pki, f"shop.{DOMAIN}").start() for _ in range(2)]
        first = await Tunnel(relay, pki, acme.node("edge"), acme_home.port).start()
        try:
            second = await Tunnel(relay, pki, other.node("edge"), other_home.port).start()
            await until(lambda: first.task.done(), "the earlier pass's edge is closed")
            answer, der = await visit(relay.public_port, f"shop.{DOMAIN}", pki)
            assert answer == b"home saw: hello\n" and der == other_home.der
            again = acme.node("edge")
            reader, writer = await control(relay, pki, again)
            answer = await ask(reader, writer, {"op": "salam", "v": 3, "names": [again.name]})
            assert answer == {"op": "error", "error": "the name shop is held here by another DecentAI, whose pass "
                                                      "began later"}
            writer.close()
            second.close()
        finally:
            first.close()
            acme_home.close()
            other_home.close()
            await relay.close()

    run(scenario())


def test_one_decentais_edges_share_its_name_through_either_root_and_a_renewed_pass(pki, acme, tmp_path, monkeypatch):
    async def scenario():
        relay = await start_relay(pki, tmp_path)
        later(monkeypatch, -timedelta(hours=1))
        acme.get_pass(tmp_path, "acme")
        homes = [await Home(pki, f"acme.{DOMAIN}").start() for _ in range(3)]
        edges = [await Tunnel(relay, pki, acme.node("edge"), homes[0].port).start(),
                 await Tunnel(relay, pki, acme.node("edge", root=1), homes[1].port).start()]
        monkeypatch.undo()
        acme.get_pass(tmp_path, "acme")  # renewed: a later pass, for the same roots
        edges.append(await Tunnel(relay, pki, acme.node("edge"), homes[2].port).start())
        try:
            assert len(relay.control.edges["acme"]) == 3
            assert not any(edge.task.done() for edge in edges)
        finally:
            for edge in edges:
                edge.close()
            for home in homes:
                home.close()
            await relay.close()

    run(scenario())


def test_two_issuers_each_let_their_own_passes_in_and_one_taken_away_closes_its_tunnels_alone(pki, acme, tmp_path):
    """Two issuers of one relay: each lets its own passes in, and taking one away closes its tunnels alone."""
    async def scenario():
        relay = await start_relay(pki, tmp_path)
        second, second_key = make_issuer(DOMAIN)
        (tmp_path / "issuers" / "second.pem").write_bytes(second)
        relay.control.refresh()
        other = Deployment(tmp_path, "other")
        acme.get_pass(tmp_path, "acme")
        other.pass_text = issue(second, second_key, other.roots_file.read_bytes(), "other")
        nodes = [acme.node("sandbox"), other.node("sandbox")]
        homes = [await Home(pki, node.name).start() for node in nodes]
        tunnels = [await Tunnel(relay, pki, node, home.port).start() for node, home in zip(nodes, homes)]
        try:
            assert {relay.control.tunnels[node.name].node.issuer for node in nodes} == {"issuer.pem", "second.pem"}
            (tmp_path / "issuers" / "second.pem").unlink()
            relay.control.refresh()
            await until(lambda: nodes[1].name not in relay.control.tunnels, "the second issuer's tunnel is closed")
            assert nodes[0].name in relay.control.tunnels
        finally:
            for tunnel in tunnels:
                tunnel.close()
            for home in homes:
                home.close()
            await relay.close()

    run(scenario())


def test_the_dates_a_pass_is_made_with_are_whole_seconds_in_utc():
    now = passes._now()
    assert now.tzinfo == timezone.utc and now.microsecond == 0
    assert abs(now - datetime.now(timezone.utc)) < timedelta(seconds=2)
