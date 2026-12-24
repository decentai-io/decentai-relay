"""The issuers a relay trusts, and the node that a certificate proves (docs/protocol.md#4-the-control-channel).

An issuer is one file in the relay's issuers directory: its certificate, which `relay issuer` made, and nothing
secret. Every DecentAI that the relay lets in holds a pass from one of them (passes.py). The directory is read again
when a file in it changed, so an issuer is added or taken away without a restart.

    issuers = Issuers("/issuers", "relay.example.net")
    issuers.load()                      True when the directory changed since it was last read
    issuers.believe(context)            the control server's TLS believes every issuer
    node = issuers.node_of(ssl_object)  Node("acme", "sandbox-3f9c….sandbox.decentai", "sandbox", …)

A node proves itself by its own certificate, signed by its deployment's signing certificate, signed by one of its two
roots, which its pass certifies, which an issuer signed. TLS checks that path, its dates and its name constraints.
`node_of` then checks what TLS doesn't: that the issuer is one of the relay's now, that the pass names one address of
this relay, and that the certificate's name is the node's own, `<kind>-<id>.<kind>.decentai`, with an id that is the
hash of its public key. So no other deployment can ever hold that name, whatever its own roots sign. Its pool, which
a certificate may name as well, is its deployment's own matter: the relay reads nothing from it.
"""

from __future__ import annotations

import hashlib
import logging
import os
import re
import ssl
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from relay.passes import domain_of, read_pass

log = logging.getLogger("relay")

#: A node's own name: `<kind>-<the first 32 hex digits of the SHA-256 of its public key>.<kind>.decentai`.
NODE = re.compile(r"^(?P<kind>[a-z][a-z0-9]{0,29})-(?P<hash>[0-9a-f]{32})\.(?P=kind)\.decentai$")
#: The name of a node's pool in its certificate, which only a node of a pool other than `default` has:
#: `<pool>.pool.<kind>.decentai`, with the pool's name as the engine allows it.
POOL = re.compile(r"[a-z0-9-]{1,50}\.pool\.(?P<kind>[a-z][a-z0-9]{0,29})\.decentai")
#: An Ed25519 public key as a certificate holds it (RFC 8410): its algorithm, and then its 32 bytes.
ED25519_KEY = bytes.fromhex("302a300506032b6570032100")


class Refused(ValueError):
    """A certificate proves no node that this relay lets in. The words say why."""


@dataclass(frozen=True)
class Node:
    """What a certificate and its pass proved.

        deployment    the deployment's name at this relay, as its pass gave it
        name          the node's own name, <kind>-<id>.<kind>.decentai
        kind          its kind
        ends          when its tunnel ends: the earlier of its certificate's end and its pass's, seconds since the epoch
        ended_by      which of the two that is: "certificate" or "pass"
        roots         the fingerprint of its DecentAI's roots, which its pass carries: the DecentAI, to the relay
        pass_began    when its pass began: of two DecentAIs given one name, the later pass holds it
        issuer        the file of the issuer that signed its pass
    """
    deployment: str
    name: str
    kind: str
    ends: float
    ended_by: str
    roots: str
    pass_began: float
    issuer: str


class Issuers:
    """The issuers in one directory, read again when it changed."""

    def __init__(self, directory: str, domain: str):
        self.directory = Path(directory)
        self.domain = domain
        #: Each issuer's certificate, as DER, and the file it is in.
        self.by_certificate: dict[bytes, str] = {}
        self.names: frozenset[str] = frozenset()
        self._stamp: Optional[tuple] = None
        #: The files that the control server's TLS believes, each as (its name, when it changed, its size).
        self._believed: set[tuple] = set()

    def _read_stamp(self) -> tuple:
        try:
            return tuple(sorted((entry.name, entry.stat().st_mtime_ns, entry.stat().st_size)
                                for entry in os.scandir(self.directory) if entry.name.endswith(".pem")))
        except OSError as why:
            log.warning("the issuers directory %s could not be read: %s", self.directory, why)
            return ()

    def load(self) -> bool:
        """Reads the directory again if it changed. A file that isn't an issuer of this relay is passed over, with a
        line in the log. Gives whether anything changed."""
        stamp = self._read_stamp()
        if stamp == self._stamp:
            return False
        self._stamp = stamp
        by_certificate: dict[bytes, str] = {}
        for file in sorted(self.directory.glob("*.pem")):
            certificate, why = self._read(file)
            if certificate is None:
                log.warning("%s is passed over: %s", file.name, why)
            else:
                by_certificate[certificate.public_bytes(serialization.Encoding.DER)] = file.name
        before = self.names
        self.by_certificate = by_certificate
        self.names = frozenset(by_certificate.values())
        for gone in sorted(before - self.names):
            log.info("issuer %s: no longer trusted", gone)
        for new in sorted(self.names - before):
            log.info("issuer %s: trusted", new)
        return True

    def _read(self, file: Path) -> tuple[Optional[x509.Certificate], str]:
        """The issuer's certificate in a file, or None and why it isn't an issuer of this relay."""
        try:
            certificates = x509.load_pem_x509_certificates(file.read_bytes())
        except (OSError, ValueError):
            return None, "it isn't an issuer's certificate"
        if len(certificates) != 1:
            return None, "it holds more than one certificate: an issuer is one"
        try:
            domain = domain_of(certificates[0])
        except ValueError as why:
            return None, str(why)
        if domain != self.domain:
            return None, f"it issues passes for {domain}, not for this relay, {self.domain}"
        return certificates[0], ""

    def believe(self, context: ssl.SSLContext) -> None:
        """Has the control server's TLS believe each issuer that it doesn't yet. An issuer it believed stays believed
        until the relay restarts; `node_of` lets in only a node of an issuer there is now."""
        for stamp in self._stamp or ():
            name = stamp[0]
            if stamp not in self._believed and name in self.names:
                try:
                    context.load_verify_locations(cafile=str(self.directory / name))
                except (OSError, ssl.SSLError) as why:
                    log.warning("%s could not be believed: %s", name, why)
                    continue
                self._believed.add(stamp)

    def node_of(self, connection: ssl.SSLObject) -> Node:
        """The node at the other end of a control connection, once TLS checked the path of its certificate.
        Raises `Refused` when it proves no node that this relay lets in."""
        path = connection.get_verified_chain() or []
        if len(path) != 4:
            raise Refused("a node shows its certificate, its signing certificate and its pass, which lead to an "
                          "issuer of this relay")
        issuer = self.by_certificate.get(bytes(path[3]))
        if issuer is None:
            raise Refused("this relay no longer trusts the issuer of that pass")
        try:
            given = read_pass(bytes(path[2]), self.domain)
        except ValueError as why:
            raise Refused(str(why)) from None
        shown = connection.getpeercert() or {}
        names = [value for kind, value in shown.get("subjectAltName", ()) if kind == "DNS"]
        nodes = [match for name in names if (match := NODE.match(name))]
        pools = [match for name in names if (match := POOL.fullmatch(name))]
        if (len(nodes) != 1 or names.count(f"{nodes[0]['kind']}.decentai") != 1 or len(names) != 2 + len(pools)
                or len(pools) > 1 or any(pool["kind"] != nodes[0]["kind"] for pool in pools)):
            raise Refused("the certificate isn't a node's: it has the names <kind>-<id>.<kind>.decentai and "
                          "<kind>.decentai, and <pool>.pool.<kind>.decentai where the node is in a pool, and no other")
        node = nodes[0]
        leaf = bytes(path[0])
        at = leaf.find(ED25519_KEY)
        if at < 0 or leaf.find(ED25519_KEY, at + 1) >= 0:
            raise Refused("the certificate's key isn't one Ed25519 key")
        key = leaf[at + len(ED25519_KEY):at + len(ED25519_KEY) + 32]
        if hashlib.sha256(key).hexdigest()[:32] != node["hash"]:
            raise Refused("the certificate's name doesn't fit its key")
        certificate_ends = ssl.cert_time_to_seconds(shown["notAfter"])
        ends, ended_by = min((certificate_ends, "certificate"), (given.ends, "pass"))
        return Node(given.name, node.group(0), node["kind"], ends, ended_by, given.roots, given.begins, issuer)
