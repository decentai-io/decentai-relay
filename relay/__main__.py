"""The relay's command line.

    python -m relay                 serves, configured from the environment (below)
    python -m relay issuer --domain <relay domain> [--years 10]
                                    makes an issuer here: issuer.pem, its certificate, for the relay's issuers
                                    directory; and issuer-key.pem, its private key, kept where passes are issued
    python -m relay pass --roots <roots file> --name <name> [--days 365] [--issuer issuer.pem] [--key issuer-key.pem]
                                    prints a pass for the DecentAI whose roots those are: its address at the relay is
                                    <name>.<relay domain>

The image runs the same: `docker run --rm --user "$(id -u)" -v "$PWD:/work" -w /work ghcr.io/decentai-io/relay pass …`.

    RELAY_DOMAIN         the relay's name, such as relay.example.net (required)
    RELAY_CERT           the PEM file of its own certificate, for that name alone (required)
    RELAY_KEY            the PEM file of that certificate's key (required)
    RELAY_ISSUERS        the directory of the issuers' certificates it trusts, one file each; /issuers
    RELAY_PUBLIC_PORT    443
    RELAY_HTTP_PORT      80
    RELAY_LISTEN         the address both listen on; every address when unset
    RELAY_ACME           where certbot's webroot challenges are served from; /data/acme
    RELAY_MACHINES       every machine of a relay of several machines: host:port, comma-separated, or a DNS
                         name whose addresses they are, each at port 443; unset for one machine
    RELAY_MACHINE        this machine's own entry in RELAY_MACHINES
    RELAY_PEER_PORT      the port the machines forward visitors to each other on; 8443
    RELAY_LOG            the log's level; INFO
"""

from __future__ import annotations

import argparse
import asyncio
import logging
import os
import signal
import sys
from pathlib import Path

from relay import VERSION
from relay.passes import DAYS, ISSUER_YEARS, issue, make_issuer
from relay.server import Config, ConfigError, Relay

log = logging.getLogger("relay")


async def serve(config: Config) -> None:
    """Runs the relay until it is told to stop."""
    relay = Relay(config)
    await relay.start()
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for signum in (signal.SIGTERM, signal.SIGINT):
        try:
            loop.add_signal_handler(signum, stop.set)
        except (NotImplementedError, RuntimeError):
            pass
    try:
        await stop.wait()
    finally:
        log.info("stopping")
        await relay.close()


def run() -> int:
    """Serves, until it is told to stop."""
    logging.basicConfig(level=(os.environ.get("RELAY_LOG") or "INFO").upper(),
                        format="%(asctime)s %(levelname)s %(message)s", stream=sys.stderr)
    log.info("decentai-relay %s", VERSION)
    try:
        config = Config.from_environment()
    except ConfigError as why:
        log.error("%s", why)
        return 2
    try:
        asyncio.run(serve(config))
    except KeyboardInterrupt:
        pass
    except OSError as why:
        log.error("the relay could not start: %s", why)
        return 1
    return 0


def make(given: argparse.Namespace) -> int:
    """`issuer`: writes issuer.pem and issuer-key.pem here, and never over files that are there."""
    certificate, key = Path("issuer.pem"), Path("issuer-key.pem")
    if certificate.exists() or key.exists():
        print("issuer.pem or issuer-key.pem is here already: an issuer is made once, and kept. Make another in an "
              "empty directory.", file=sys.stderr)
        return 1
    made, private = make_issuer(given.domain, given.years)
    descriptor = os.open(key, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "wb") as file:
        file.write(private)
    certificate.write_bytes(made)
    print(f"Made the issuer of {given.domain}:\n"
          f"  issuer.pem      its certificate: put it in the relay's issuers directory, on every machine of it\n"
          f"  issuer-key.pem  its private key: keep it safe, where you issue passes; the relay itself never needs it.\n"
          f"                  Whoever has it can let DecentAIs into the relay.")
    return 0


def give(given: argparse.Namespace) -> int:
    """`pass`: prints a pass."""
    try:
        text = issue(Path(given.issuer).read_bytes(), Path(given.key).read_bytes(), Path(given.roots).read_bytes(),
                     given.name, given.days)
    except OSError as why:
        print(f"{why.filename} couldn't be read: {why.strerror}", file=sys.stderr)
        return 1
    except ValueError as why:
        print(f"No pass: {why}.", file=sys.stderr)
        return 1
    sys.stdout.write(text)
    return 0


def main(arguments: list[str] | None = None) -> int:
    arguments = sys.argv[1:] if arguments is None else arguments
    if not arguments:
        return run()
    parser = argparse.ArgumentParser(prog="relay", description="The DecentAI relay: serves with no arguments.")
    commands = parser.add_subparsers(dest="command", required=True)
    issuer = commands.add_parser("issuer", help="makes an issuer, which lets DecentAIs into the relay by passes")
    issuer.add_argument("--domain", required=True, help="the relay's domain, such as relay.example.net")
    issuer.add_argument("--years", type=int, default=ISSUER_YEARS, help=f"how long it lasts; {ISSUER_YEARS}")
    issuer.set_defaults(run=make)
    one = commands.add_parser("pass", help="prints a pass for a DecentAI, from its roots")
    one.add_argument("--roots", required=True, help="the DecentAI's roots, as its Ways in page copies them")
    one.add_argument("--name", required=True, help="its name at the relay: its address is <name>.<relay domain>")
    one.add_argument("--days", type=int, default=DAYS, help=f"how long the pass lasts; {DAYS}")
    one.add_argument("--issuer", default="issuer.pem", help="the issuer's certificate; issuer.pem")
    one.add_argument("--key", default="issuer-key.pem", help="the issuer's private key; issuer-key.pem")
    one.set_defaults(run=give)
    given = parser.parse_args(arguments)
    try:
        return given.run(given)
    except ValueError as why:
        print(f"{why}.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
