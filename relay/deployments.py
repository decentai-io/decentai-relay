"""The deployments a relay serves, and the node that a certificate proves (docs/protocol.md#2-who-may-connect).

A deployment is one file in the relay's deployments directory: `<name>.pem`, its two roots' certificates, the same
`roots.pem` that each of its nodes holds. Nothing in it is secret. Its name is its public address at the relay,
`<name>.<the relay's domain>`, where the deployment's edges are reached. The directory is read again when a file in
it changed, so a deployment is added or taken away without a restart.

    deployments = Deployments("/deployments")
    deployments.load()                      True when the directory changed since it was last read
    deployments.believe(context)            the control server's TLS believes every deployment's roots
    node = deployments.node_of(ssl_object)  Node("acme", "sandbox-3f9c….sandbox.decentai", "sandbox", ends)

A node proves itself the way it does to the other nodes of its deployment: by its own certificate, signed by its
deployment's signing certificate, signed by one of its two roots. TLS checks that path, and its dates. `node_of`
then checks what TLS doesn't: that the root is one of a deployment this relay serves, and that the certificate's
name is the node's own, `<kind>-<id>.<kind>.decentai`, with an id that is the hash of its public key. So no other
deployment can ever hold that name, whatever its own roots sign.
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

log = logging.getLogger("relay")

#: A deployment's name: one label of a host's name.
NAME = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
#: A node's own name: `<kind>-<the first 32 hex digits of the SHA-256 of its public key>.<kind>.decentai`.
NODE = re.compile(r"^(?P<kind>[a-z][a-z0-9]{0,29})-(?P<hash>[0-9a-f]{32})\.(?P=kind)\.decentai$")
#: An Ed25519 public key as a certificate holds it (RFC 8410): its algorithm, and then its 32 bytes.
ED25519_KEY = bytes.fromhex("302a300506032b6570032100")
_BEGIN, _END = "-----BEGIN CERTIFICATE-----", "-----END CERTIFICATE-----"


class Refused(ValueError):
    """A certificate proves no node of a deployment this relay serves. The words say why."""


@dataclass(frozen=True)
class Node:
    """What a certificate proved: the deployment, the node's own name and kind, and when the certificate ends."""
    deployment: str
    name: str
    kind: str
    ends: float


class Deployments:
    """The deployments in one directory, read again when it changed."""

    def __init__(self, directory: str):
        self.directory = Path(directory)
        #: Each root's certificate, as DER, and the deployment it is one of the two roots of.
        self.by_root: dict[bytes, str] = {}
        self.names: frozenset[str] = frozenset()
        self._stamp: Optional[tuple] = None
        #: The files that the control server's TLS believes, each as (its name, when it changed, its size).
        self._believed: set[tuple] = set()

    def _read_stamp(self) -> tuple:
        try:
            return tuple(sorted((entry.name, entry.stat().st_mtime_ns, entry.stat().st_size)
                                for entry in os.scandir(self.directory) if entry.name.endswith(".pem")))
        except OSError as why:
            log.warning("the deployments directory %s could not be read: %s", self.directory, why)
            return ()

    def load(self) -> bool:
        """Reads the directory again if it changed. A file that isn't a deployment's is passed over, with a line in
        the log. Gives whether anything changed."""
        stamp = self._read_stamp()
        if stamp == self._stamp:
            return False
        self._stamp = stamp
        by_root: dict[bytes, str] = {}
        for file in sorted(self.directory.glob("*.pem")):
            name = file.stem.lower()
            roots = self._roots_in(file)
            if not NAME.match(name):
                log.warning("%s is passed over: a deployment's name is one label of a host's name", file.name)
            elif roots is None:
                log.warning("%s is passed over: it doesn't hold exactly two certificates", file.name)
            elif taken := next((by_root[root] for root in roots if root in by_root), None):
                log.warning("%s is passed over: a root of it is %s's", file.name, taken)
            else:
                by_root.update((root, name) for root in roots)
        before = self.names
        self.by_root = by_root
        self.names = frozenset(by_root.values())
        for gone in sorted(before - self.names):
            log.info("deployment %s: no longer served", gone)
        for new in sorted(self.names - before):
            log.info("deployment %s: served", new)
        return True

    @staticmethod
    def _roots_in(file: Path) -> Optional[list[bytes]]:
        """The two certificates of a roots file, as DER, or None when it holds anything else."""
        try:
            text = file.read_text(encoding="ascii")
        except (OSError, UnicodeDecodeError):
            return None
        blocks = re.findall(rf"{_BEGIN}[^-]+{_END}", text)
        try:
            roots = [ssl.PEM_cert_to_DER_cert(block) for block in blocks]
        except ValueError:
            return None
        return roots if len(roots) == 2 and roots[0] != roots[1] else None

    def believe(self, context: ssl.SSLContext) -> None:
        """Has the control server's TLS believe the roots of each deployment's file that it doesn't yet. A root it
        believed stays believed until the relay restarts; `node_of` serves only the deployments there are now."""
        for stamp in self._stamp or ():
            name = stamp[0]
            if stamp not in self._believed and name[:-len(".pem")].lower() in self.names:
                try:
                    context.load_verify_locations(cafile=str(self.directory / name))
                except (OSError, ssl.SSLError) as why:
                    log.warning("%s could not be believed: %s", name, why)
                    continue
                self._believed.add(stamp)

    def node_of(self, connection: ssl.SSLObject) -> Node:
        """The node at the other end of a control connection, once TLS checked the path of its certificate.
        Raises `Refused` when it proves no node of a deployment this relay serves."""
        path = connection.get_verified_chain() or []
        if len(path) != 3:
            raise Refused("a node's certificate comes with its signing certificate, and leads to a root")
        deployment = self.by_root.get(bytes(path[-1]))
        if deployment is None:
            raise Refused("this relay serves no deployment with that root: its operator adds the deployment's "
                          "roots file")
        shown = connection.getpeercert() or {}
        names = [value for kind, value in shown.get("subjectAltName", ()) if kind == "DNS"]
        nodes = [match for name in names if (match := NODE.match(name))]
        if len(names) != 2 or len(nodes) != 1 or f"{nodes[0]['kind']}.decentai" not in names:
            raise Refused("the certificate isn't a node's: it has exactly two names, <kind>-<id>.<kind>.decentai "
                          "and <kind>.decentai")
        node = nodes[0]
        leaf = bytes(path[0])
        at = leaf.find(ED25519_KEY)
        if at < 0 or leaf.find(ED25519_KEY, at + 1) >= 0:
            raise Refused("the certificate's key isn't one Ed25519 key")
        key = leaf[at + len(ED25519_KEY):at + len(ED25519_KEY) + 32]
        if hashlib.sha256(key).hexdigest()[:32] != node["hash"]:
            raise Refused("the certificate's name doesn't fit its key")
        return Node(deployment, node.group(0), node["kind"], ssl.cert_time_to_seconds(shown["notAfter"]))
