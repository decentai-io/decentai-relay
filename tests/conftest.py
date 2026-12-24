"""The relay's tests: a real relay on ports of its own choosing, with an issuer of its own; real nodes of throwaway
deployments, each with a pass from that issuer; a server at home behind each; and a throwaway public CA for the
relay's own certificate.

    python -m pytest tests -q

The relay's domain is `localhost`, so that a node finds the relay by its name with no DNS of its own; visitors
connect to 127.0.0.1 and name a node, or `<name>.localhost`, in their SNI.
"""

from __future__ import annotations

import asyncio
import datetime
import hashlib
import json
import ssl
import sys
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.x509.oid import NameOID

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

from relay.passes import issue, make_issuer  # noqa: E402
from relay.server import Config, Relay  # noqa: E402

DOMAIN = "localhost"
_PEM = serialization.Encoding.PEM


def _now() -> datetime.datetime:
    return datetime.datetime.now(datetime.timezone.utc)


class PKI:
    """A public CA made for one test, which issues the relay's own certificate and the servers' at home."""

    def __init__(self, folder: Path):
        self.folder = folder
        self.key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Throwaway test CA")])
        self.certificate = (
            x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(self.key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(_now() - datetime.timedelta(minutes=5))
            .not_valid_after(_now() + datetime.timedelta(days=1))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False),
                           critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(self.key.public_key()), critical=False)
            .sign(self.key, hashes.SHA256()))
        self.ca = str(folder / "ca.pem")
        Path(self.ca).write_bytes(self.certificate.public_bytes(_PEM))
        self.issued = 0

    def issue(self, *names: str) -> tuple[str, str, bytes]:
        """(certificate path, key path, the certificate's DER) for the names."""
        self.issued += 1
        key = ec.generate_private_key(ec.SECP256R1())
        certificate = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, names[0])]))
            .issuer_name(self.certificate.subject).public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(_now() - datetime.timedelta(minutes=5))
            .not_valid_after(_now() + datetime.timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(name) for name in names]),
                           critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(self.key.public_key()),
                           critical=False)
            .sign(self.key, hashes.SHA256()))
        cert_path = self.folder / f"leaf{self.issued}.pem"
        key_path = self.folder / f"leaf{self.issued}.key"
        cert_path.write_bytes(certificate.public_bytes(_PEM))
        key_path.write_bytes(key.private_bytes(_PEM, serialization.PrivateFormat.PKCS8,
                                               serialization.NoEncryption()))
        return str(cert_path), str(key_path), certificate.public_bytes(serialization.Encoding.DER)

    def client(self) -> ssl.SSLContext:
        return ssl.create_default_context(cafile=self.ca)


class Node:
    """A node's certificate and key, as its deployment's registrar would sign them. What it shows the relay is its
    certificate, its signing certificate, and its deployment's pass as it is when the node connects."""

    def __init__(self, deployment: "Deployment", leaf: bytes, key: str, name: str, kind: str, number: int,
                 root: int = 0):
        self.deployment, self.leaf, self.key, self.name, self.kind = deployment, leaf, key, name, kind
        self.number, self.root = number, root

    @property
    def cert(self) -> str:
        """The file of what it shows, written anew each time from its deployment's current pass."""
        shown = self.deployment.folder / f"node{self.number}.pem"
        signing = self.deployment.signings[self.root][0]
        shown.write_bytes(self.leaf + signing.public_bytes(_PEM) + self.deployment.pass_text.encode())
        return str(shown)


def issuer_of(folder: Path) -> tuple[bytes, bytes]:
    """The issuer of the relays started in `folder`, made by `relay issuer`'s own code the first time: its
    certificate and key, the certificate also in the relays' issuers directory."""
    certificate, key = folder / "issuer.pem", folder / "issuer-key.pem"
    if not certificate.exists():
        made, private = make_issuer(DOMAIN)
        certificate.write_bytes(made)
        key.write_bytes(private)
        (folder / "issuers").mkdir(exist_ok=True)
        (folder / "issuers" / "issuer.pem").write_bytes(made)
    return certificate.read_bytes(), key.read_bytes()


class Deployment:
    """A throwaway DecentAI deployment: its two roots, its signing certificate, and the nodes it signs, made the
    way a registrar makes them (an id that is the hash of the node's Ed25519 key, its kind, and its pool if any)."""

    KINDS = ("api", "runtime", "sandbox", "edge")

    def __init__(self, folder: Path, label: str = "test"):
        self.folder = folder / f"deployment-{label}"
        self.folder.mkdir(parents=True)
        self.label = label
        self.root_keys = [ed25519.Ed25519PrivateKey.generate() for _ in range(2)]
        self.roots = [self._root(key, f"{label} root {number}") for number, key in enumerate(self.root_keys, 1)]
        self.roots_file = self.folder / "roots.pem"
        self.roots_file.write_bytes(b"".join(root.public_bytes(_PEM) for root in self.roots))
        #: A signing certificate under each root, and its key: the first signs, the second only once the deployment
        #: moved to its backup root.
        self.signings = [self._signing(number) for number in range(2)]
        self.signing, self.signing_key = self.signings[0]
        self.made = 0
        #: Its pass from a relay's issuer, as PEM: none until it gets one.
        self.pass_text = ""

    def _signing(self, root: int) -> tuple[x509.Certificate, ed25519.Ed25519PrivateKey]:
        key = ed25519.Ed25519PrivateKey.generate()
        certificate = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"{self.label} signing {root + 1}")]))
            .issuer_name(self.roots[root].subject).public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(_now() - datetime.timedelta(minutes=5))
            .not_valid_after(_now() + datetime.timedelta(days=1))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False),
                           critical=True)
            .add_extension(x509.NameConstraints(
                permitted_subtrees=[x509.DNSName(f"{kind}.decentai") for kind in self.KINDS],
                excluded_subtrees=None), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(self.root_keys[root].public_key()),
                           critical=False)
            .sign(self.root_keys[root], None))
        return certificate, key

    @staticmethod
    def _root(key: ed25519.Ed25519PrivateKey, name: str) -> x509.Certificate:
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
        return (
            x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(_now() - datetime.timedelta(minutes=5))
            .not_valid_after(_now() + datetime.timedelta(days=30))
            .add_extension(x509.BasicConstraints(ca=True, path_length=1), critical=True)
            .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False),
                           critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
            .sign(key, None))

    def node(self, kind: str, seconds: float = 86400.0, name: str = "", root: int = 0,
             more: tuple[str, ...] = ()) -> Node:
        """A node of `kind` whose certificate ends in `seconds`, signed under its first root, or its second with
        `root=1`. `name` gives it another node's name instead of its own: a certificate the relay refuses.
        `more` are the names that its certificate has beside its own and its kind's, such as its pool's."""
        signing, signing_key = self.signings[root]
        self.made += 1
        key = ed25519.Ed25519PrivateKey.generate()
        raw = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        own = f"{kind}-{hashlib.sha256(raw).hexdigest()[:32]}.{kind}.decentai"
        name = name or own
        certificate = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)]))
            .issuer_name(signing.subject).public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(_now() - datetime.timedelta(minutes=5))
            .not_valid_after(_now() + datetime.timedelta(seconds=seconds))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(each)
                                                        for each in (name, f"{kind}.decentai", *more)]),
                           critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(signing_key.public_key()),
                           critical=False)
            .sign(signing_key, None))
        private = self.folder / f"node{self.made}.key"
        private.write_bytes(key.private_bytes(_PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        return Node(self, certificate.public_bytes(_PEM), str(private), name, kind, self.made, root)

    def get_pass(self, relay_folder: Path, name: str, days: int = 365) -> str:
        """A pass from the issuer of the relays in `relay_folder`, as `name`, which its nodes show from then on."""
        self.pass_text = issue(*issuer_of(relay_folder), self.roots_file.read_bytes(), name, days)
        return self.pass_text


@pytest.fixture
def pki(tmp_path) -> PKI:
    return PKI(tmp_path)


@pytest.fixture
def acme(tmp_path) -> Deployment:
    return Deployment(tmp_path, "acme")


async def start_relay(pki: PKI, folder: Path, **changes) -> Relay:
    cert, key, _ = pki.issue(DOMAIN)
    issuer_of(folder)
    config = Config(domain=DOMAIN, cert=cert, key=key, issuers=str(folder / "issuers"),
                    public_port=0, http_port=0, listen="127.0.0.1", acme=str(folder / "acme"))
    for name, value in changes.items():
        setattr(config, name, value)
    config.check()
    relay = Relay(config)
    relay.control.ISSUERS_CHECK_SECONDS = 0.0
    await relay.start()
    return relay


async def until(condition, what: str, seconds: float = 5.0) -> None:
    deadline = asyncio.get_running_loop().time() + seconds
    while not condition():
        if asyncio.get_running_loop().time() > deadline:
            raise AssertionError(f"timed out waiting until {what}")
        await asyncio.sleep(0.02)


def node_tls(pki: PKI, node: Node | None) -> ssl.SSLContext:
    """What a node connects to the relay with: the relay's certificate checked, TLS 1.3, its own shown."""
    context = pki.client()
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    if node is not None:
        context.load_cert_chain(node.cert, node.key)
    return context


async def control(relay: Relay, pki: PKI, node: Node | None):
    """A raw control connection to the relay, as `node` (None: with no certificate)."""
    return await asyncio.wait_for(asyncio.open_connection(
        "127.0.0.1", relay.public_port, ssl=node_tls(pki, node), server_hostname=DOMAIN), 5)


async def ask(reader, writer, message: dict) -> dict:
    """Writes one line, and gives the answer's: {} when the relay closed instead, as it does after a TLS alert."""
    writer.write(json.dumps(message).encode() + b"\n")
    await writer.drain()
    try:
        line = await asyncio.wait_for(reader.readline(), 5)
    except (ssl.SSLError, ConnectionError, OSError):
        return {}
    return json.loads(line) if line else {}


class Tunnel:
    """A node's side of the protocol, as small as a test needs: it says salam, answers pings, and joins each
    stream to a server at home."""

    def __init__(self, relay: Relay, pki: PKI, node: Node, home_port: int):
        self.relay, self.pki, self.node, self.home_port = relay, pki, node, home_port
        self.ready: dict = {}
        self.writer = None
        self.task: asyncio.Task | None = None

    async def start(self) -> "Tunnel":
        reader, self.writer = await control(self.relay, self.pki, self.node)
        self.ready = await ask(reader, self.writer, {"op": "salam", "v": 3, "names": [self.node.name]})
        assert self.ready.get("op") == "ready", self.ready
        self.task = asyncio.ensure_future(self._serve(reader))
        return self

    async def _serve(self, reader) -> None:
        while line := await reader.readline():
            message = json.loads(line)
            if message["op"] == "ping":
                self.writer.write(b'{"op":"pong"}\n')
            elif message["op"] == "open":
                asyncio.ensure_future(self._join(message["stream"]))

    async def _join(self, stream: str) -> None:
        reader, writer = await control(self.relay, self.pki, self.node)
        writer.write(json.dumps({"op": "join", "v": 3, "stream": stream}).encode() + b"\n")
        await writer.drain()
        home_reader, home_writer = await asyncio.open_connection("127.0.0.1", self.home_port)
        from relay.streams import splice
        await splice(reader, writer, home_reader, home_writer)

    def close(self) -> None:
        if self.task is not None:
            self.task.cancel()
        if self.writer is not None:
            self.writer.close()


class Home:
    """A TLS server at home: answers each line with 'home saw: <line>', and keeps what it received."""

    def __init__(self, pki: PKI, *names: str):
        self.cert, self.key, self.der = pki.issue(*names)
        self.received: list[bytes] = []
        self.server = None
        self.port = 0

    async def start(self) -> "Home":
        context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
        context.load_cert_chain(self.cert, self.key)
        self.server = await asyncio.start_server(self._serve, "127.0.0.1", 0, ssl=context)
        self.port = self.server.sockets[0].getsockname()[1]
        return self

    async def _serve(self, reader, writer):
        try:
            line = await reader.readline()
            self.received.append(line)
            writer.write(b"home saw: " + line)
            await writer.drain()
        finally:
            writer.close()

    def close(self):
        self.server.close()


async def visit(port: int, sni: str, pki: PKI, line: bytes = b"hello\n", host: str = "127.0.0.1") -> tuple[bytes, bytes]:
    """A visitor: connects to the relay at ``host`` naming ``sni``, checks the certificate it is shown, and returns
    (the answer, that certificate's DER)."""
    reader, writer = await asyncio.wait_for(asyncio.open_connection(
        host, port, ssl=pki.client(), server_hostname=sni), 5)
    try:
        der = writer.get_extra_info("ssl_object").getpeercert(binary_form=True)
        writer.write(line)
        await writer.drain()
        return await asyncio.wait_for(reader.readline(), 5), der
    finally:
        writer.close()
