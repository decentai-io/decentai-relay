"""Passes: how a relay knows the DecentAIs it lets in (docs/protocol.md#2-the-issuer-and-the-pass).

A relay's operator runs an issuer: a certificate authority of its own, whose certificate is in the relay's issuers
directory. For each DecentAI that the operator lets in, the issuer signs a pass: a cross-certificate of each of the
deployment's two roots, with the root's own subject and public key, and two names: the deployment's address at the
relay, and its roots' fingerprint, which tells the relay which DecentAI it is whichever root a node's path goes
through. A node shows its pass after its own certificate and its signing certificate, and TLS finds the path

    the node's certificate -> its signing certificate -> the pass (its root, as the issuer certified it) -> the issuer

Nothing of a DecentAI is kept on the relay: the pass carries the operator's decision, and its end.

    issuer, key = make_issuer("relay.example.net")            the issuer's certificate and private key, as PEM
    text = issue(issuer, key, roots, "acme", days=365)         a pass, two certificates as PEM, for roots.pem
    read = read_pass(der, "relay.example.net")                 Pass("acme", begins, ends, roots)

The relay's TLS checks every connection's path itself; this module makes issuers and passes, and reads a pass's name
and dates once TLS has checked it.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.x509.oid import NameOID

#: A deployment's name at a relay: one label of a host's name.
NAME = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
#: The name that every node's certificate is under, and so the only one a pass lets a deployment sign for.
NODES = "decentai"
#: A pass's second name: the fingerprint of the DecentAI's roots, as `decentai roots` and its Ways in page show it.
ROOTS = re.compile(r"^decentai:roots:(?P<fingerprint>[0-9a-f]{64})$")
#: What an issuer's common name ends with, after the relay's domain.
ISSUER_WORDS = " pass issuer"
#: A pass lasts this long unless its operator says otherwise.
DAYS = 365
#: An issuer lasts this long unless its operator says otherwise.
ISSUER_YEARS = 10
#: A certificate begins this long before it is made, for clocks that differ a little.
EARLY = timedelta(minutes=1)

_PEM = serialization.Encoding.PEM
#: Signs certificates, and nothing else.
_SIGNS_CERTIFICATES = x509.KeyUsage(
    digital_signature=False, content_commitment=False, key_encipherment=False, data_encipherment=False,
    key_agreement=False, key_cert_sign=True, crl_sign=False, encipher_only=False, decipher_only=False,
)


@dataclass(frozen=True)
class Pass:
    """What a pass says, once TLS checked it: the deployment's name at the relay, when the pass began and ends (as
    seconds since the epoch), and the fingerprint of the DecentAI's roots, which is the DecentAI as far as the relay
    knows."""
    name: str
    begins: float
    ends: float
    roots: str


def _now() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)


def _raw(key: Ed25519PublicKey) -> bytes:
    return key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def make_issuer(domain: str, years: int = ISSUER_YEARS) -> tuple[bytes, bytes]:
    """A new issuer for the relay `domain`: its certificate and its private key, each as PEM.

    The certificate is its own issuer, signs certificates alone, and may sign only for the relay's names and the
    nodes' names below them: a pass for another relay's domain, made with this issuer's key, fails every relay's
    path validation. It lasts `years`."""
    domain = domain.strip().lower().rstrip(".")
    if not re.fullmatch(r"([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z]([a-z0-9-]{0,61}[a-z0-9])?", domain):
        raise ValueError(f"{domain!r} isn't a relay's domain, such as relay.example.net")
    if not 1 <= years <= 30:
        raise ValueError("an issuer lasts from 1 to 30 years")
    key = Ed25519PrivateKey.generate()
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"{domain}{ISSUER_WORDS}")])
    now = _now()
    certificate = (
        x509.CertificateBuilder()
        .serial_number(x509.random_serial_number())
        .issuer_name(name)
        .subject_name(name)
        .public_key(key.public_key())
        .not_valid_before(now - EARLY)
        .not_valid_after(now + timedelta(days=365 * years + years // 4))
        .add_extension(x509.BasicConstraints(ca=True, path_length=2), critical=True)  # the pass, the signing below it
        .add_extension(_SIGNS_CERTIFICATES, critical=True)
        .add_extension(x509.NameConstraints([x509.DNSName(domain), x509.DNSName(NODES)], None), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .sign(key, None)
    )
    private = key.private_bytes(_PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    return certificate.public_bytes(_PEM), private


def domain_of(issuer: x509.Certificate) -> str:
    """The relay's domain that an issuer issues passes for: the one name of its constraints that isn't the nodes'.
    Raises ValueError for a certificate that isn't an issuer's."""
    try:
        constraints = issuer.extensions.get_extension_for_class(x509.NameConstraints).value
        authority = issuer.extensions.get_extension_for_class(x509.BasicConstraints).value
    except x509.ExtensionNotFound:
        raise ValueError("that certificate isn't an issuer's: `relay issuer` makes one") from None
    names = [each.value for each in constraints.permitted_subtrees or [] if isinstance(each, x509.DNSName)]
    domains = [name for name in names if name != NODES]
    if not authority.ca or len(domains) != 1 or not isinstance(issuer.public_key(), Ed25519PublicKey):
        raise ValueError("that certificate isn't an issuer's: `relay issuer` makes one")
    return domains[0]


def fingerprint_of(roots: list[x509.Certificate]) -> str:
    """The fingerprint of a DecentAI's roots: the SHA-256 of their certificates as DER, in the order of their bytes,
    in hex, as the engine computes it. The order that a roots file holds them in doesn't change it."""
    return hashlib.sha256(b"".join(sorted(root.public_bytes(serialization.Encoding.DER) for root in roots))).hexdigest()


def read_roots(roots: bytes) -> list[x509.Certificate]:
    """The two roots of a roots file, as `decentai roots` prints it and the app's Copy roots copies it. Raises
    ValueError when it isn't two different roots' certificates."""
    try:
        certificates = x509.load_pem_x509_certificates(roots)
    except ValueError:
        raise ValueError("the roots aren't certificates: copy them again, whole") from None
    keys = [certificate.public_key() for certificate in certificates]
    if len(certificates) != 2 or not all(isinstance(key, Ed25519PublicKey) for key in keys) \
            or _raw(keys[0]) == _raw(keys[1]):
        raise ValueError("a DecentAI's roots are two different certificates, each with an Ed25519 key")
    for certificate in certificates:
        try:
            authority = certificate.extensions.get_extension_for_class(x509.BasicConstraints).value
        except x509.ExtensionNotFound:
            authority = None
        if authority is None or not authority.ca or certificate.issuer != certificate.subject:
            raise ValueError("a DecentAI's roots are its own two authorities: these are other certificates")
    return certificates


def issue(issuer: bytes, key: bytes, roots: bytes, name: str, days: int = DAYS) -> str:
    """A pass for the DecentAI whose roots file is `roots`, under `name` at the issuer's relay, for `days`: two
    certificates as PEM, one for each root, with the same name and dates. Never later than the issuer's own end.
    Raises ValueError, with words for the operator, when anything given isn't what it should be."""
    try:
        issuer_certificate = x509.load_pem_x509_certificate(issuer)
    except ValueError:
        raise ValueError("the issuer's certificate isn't a certificate: `relay issuer` makes it") from None
    try:
        issuer_key = serialization.load_pem_private_key(key, None)
    except (ValueError, TypeError):
        raise ValueError("the issuer's key isn't a private key that `relay issuer` made") from None
    if not isinstance(issuer_key, Ed25519PrivateKey) or _raw(issuer_key.public_key()) != _raw(
            issuer_certificate.public_key()):
        raise ValueError("the issuer's key isn't the key of that issuer's certificate")
    domain = domain_of(issuer_certificate)
    name = name.strip().lower()
    if not NAME.match(name):
        raise ValueError(f"{name!r} isn't a name: one label of a host's name, letters, digits and inner hyphens, "
                         "at most 63, such as acme")
    if not 1 <= days <= 3660:
        raise ValueError("a pass lasts from 1 to 3,660 days")
    now = _now()
    ends = min(now + timedelta(days=days), issuer_certificate.not_valid_after_utc)
    if ends <= now:
        raise ValueError("the issuer's certificate has ended: renew it with its key, or make a new issuer")
    address = f"{name}.{domain}"
    given = read_roots(roots)
    names = x509.SubjectAlternativeName([x509.DNSName(address),
                                         x509.UniformResourceIdentifier(f"decentai:roots:{fingerprint_of(given)}")])
    texts = []
    for root in given:
        try:
            identifier = root.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value
        except x509.ExtensionNotFound:
            identifier = x509.SubjectKeyIdentifier.from_public_key(root.public_key())
        certificate = (
            x509.CertificateBuilder()
            .serial_number(x509.random_serial_number())
            .issuer_name(issuer_certificate.subject)
            .subject_name(root.subject)  # so that the signing certificate's issuer finds it
            .public_key(root.public_key())
            .not_valid_before(now - EARLY)
            .not_valid_after(ends)
            .add_extension(x509.BasicConstraints(ca=True, path_length=1), critical=True)  # as the root's own
            .add_extension(_SIGNS_CERTIFICATES, critical=True)
            .add_extension(identifier, critical=False)  # the root's: the signing certificate names it
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()), critical=False)
            .add_extension(names, critical=False)
            .add_extension(x509.NameConstraints([x509.DNSName(NODES)], None), critical=True)
            .sign(issuer_key, None)
        )
        texts.append(certificate.public_bytes(_PEM).decode())
    return "".join(texts)


def read_pass(der: bytes, domain: str) -> Pass:
    """What a pass says, from the certificate that TLS found it as on a node's path. Raises ValueError, with words for
    the log and the node, when it doesn't name one address of this relay and one DecentAI's roots."""
    try:
        certificate = x509.load_der_x509_certificate(der)
        given = certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        names = given.get_values_for_type(x509.DNSName)
        fingerprints = [match["fingerprint"] for uri in given.get_values_for_type(x509.UniformResourceIdentifier)
                        if (match := ROOTS.match(uri))]
    except (ValueError, x509.ExtensionNotFound):
        names, fingerprints = [], []
    suffix = f".{domain}"
    name = names[0][:-len(suffix)] if len(names) == 1 and names[0].endswith(suffix) else ""
    if not NAME.match(name) or len(fingerprints) != 1:
        raise ValueError(f"the pass doesn't name one address at this relay, <name>.{domain}, and one DecentAI's roots")
    return Pass(name, certificate.not_valid_before_utc.timestamp(), certificate.not_valid_after_utc.timestamp(),
                fingerprints[0])
