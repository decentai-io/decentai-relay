# decentai-relay

A relay that lets a DecentAI node behind NAT be reached, without opening a port and without the relay
ever seeing the traffic. A runtime, a sandbox or any node but the registrar that nothing can connect to
is reached through it by the other nodes of its deployment; a deployment's edge is reached through it by
people, at the deployment's own address on the relay.

- **End-to-end TLS.** The relay reads only the server name a connection asks for, and forwards the
  connection unopened to the node that owns that name. Certificates and keys stay on the node.
- **Only the DecentAIs you let in, by a pass.** You give a DecentAI a pass: a certificate of its roots,
  signed by your relay's issuer, with its name at the relay. Its nodes show the pass after their own
  certificates, and the relay checks the path. The relay keeps no list, and nothing secret of anyone's:
  a relay can be offered as a service, with passes issued from a site.
- **No port forwarding.** The node keeps one outgoing connection to the relay.
- **One machine, or a thousand.** A relay may run on several machines behind one domain and a network
  load balancer: each node is at home on two of them, worked out from its name, and the machines share
  nothing but their list ([docs/running.md](docs/running.md#5-several-machines)).
- **Small.** Python's standard library and PyCA cryptography; one container, and nothing kept on disk but
  its certificate and its issuers' certificates.
- **Yours to run.** DecentAI runs no relay of its own. Run one for yourself, your family, your company
  or anyone, under the Apache License 2.0.

```
relay/              the relay: routing by SNI, issuers and passes, the control protocol
tests/              end to end: a real relay, nodes of throwaway deployments with passes, a TLS server behind each
docs/protocol.md    the protocol, version 3
docs/running.md     running a relay
deploy/setup.sh     a relay on a fresh Debian or Ubuntu server, in one go
deploy/docker-compose.yml
Dockerfile          the image: ghcr.io/decentai-io/relay
```

## Run one

Point `relay.example.net` and `*.relay.example.net` at a server with ports 80 and 443 open, then on it:

```sh
git clone https://github.com/decentai-io/decentai-relay.git
cd decentai-relay
sudo bash deploy/setup.sh relay.example.net --email you@example.com
```

It gets the relay's certificate, makes its issuer, and starts it. Then, for each DecentAI you let in:

1. Its root user copies its roots on Deployment › Ways in, and sends them to you.
2. You save them on the server, as `acme-roots.pem`, and print its pass:
   ```sh
   sudo relay-pass acme acme-roots.pem
   ```
3. You send the pass back. Pasted on Ways in, as a way in of the type **relay**, it makes the DecentAI's
   address `acme.relay.example.net`.

Everything else, including renewing passes, several machines and running it without the script:
[docs/running.md](docs/running.md).

## Use one

For people to reach a DecentAI: its pass, pasted under Deployment › Ways in as a way in of the type
**relay**. A node that nothing can connect to is added with the pass, saved in a file:

```sh
sudo decentai add sandbox --from <join text> --relay-pass acme-pass.pem
```

## Tests

Python 3.13 or later, with `pytest` and `cryptography`:

```sh
python -m pytest tests -q
```

They start a real relay on ports of its own choosing with `localhost` as its domain and an issuer of its
own, real nodes of throwaway deployments with passes, and a TLS server behind each, and check that a
visitor reaches the node with the node's certificate, that the relay never carries a plaintext byte, and
that it refuses every node it should: no pass, an ended one, one for other roots or another relay, one from
an issuer it doesn't trust.

## Licence

Copyright 2026 DECENT INTELLIGENCE ARTIFICIAL SERVICES. Licensed under the Apache License, Version 2.0
([LICENSE](LICENSE)). Security reports: [SECURITY.md](SECURITY.md). Contributions:
[CONTRIBUTING.md](CONTRIBUTING.md).
