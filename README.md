# decentai-relay

A relay that lets a DecentAI node behind NAT be reached, without opening a port and without the relay
ever seeing the traffic. A runtime, a sandbox or any node but the registrar that nothing can connect to
is reached through it by the other nodes of its deployment; a deployment's edge is reached through it by
people, at the deployment's own address on the relay.

- **End-to-end TLS.** The relay reads only the server name a connection asks for, and passes the
  connection through unopened to the node that owns that name. Certificates and keys stay on the node.
- **Only the deployments you choose.** The relay serves a deployment when its roots file, two public
  certificates, is in its deployments directory. A node proves it belongs with its own certificate, as
  it does to the other nodes of its deployment. There is nothing to register and no key to hand out.
- **No port forwarding.** The node keeps one outgoing connection to the relay.
- **One machine, or a thousand.** A relay may run on several machines behind one domain and a network
  load balancer: each node is at home on two of them, worked out from its name, and the machines share
  nothing but their list ([docs/running.md](docs/running.md#5-several-machines)).
- **Small.** Python's standard library and nothing else; one container, and nothing kept on disk but
  its certificate and the roots files.
- **Yours to run.** DecentAI runs no relay of its own. Run one for yourself, your family, your company
  or anyone, under the Apache License 2.0.

```
relay/              the relay: routing by SNI, the deployments it serves, the control protocol
tests/              end to end: a real relay, nodes of throwaway deployments, a TLS server behind each
docs/protocol.md    the protocol, version 2
docs/running.md     running a relay
deploy/setup.sh     a relay on a fresh Debian or Ubuntu server, in one go
deploy/docker-compose.yml
Dockerfile          the image: ghcr.io/decentai-io/relay
```

## Run one

Point `relay.example.net` and `*.relay.example.net` at a server with ports 80 and 443 open. On any
machine of the deployment it is to serve, print the deployment's roots file:

```sh
sudo decentai roots > acme.pem
```

Copy `acme.pem` to the server, then on it:

```sh
git clone https://github.com/decentai-io/decentai-relay.git
cd decentai-relay
sudo bash deploy/setup.sh relay.example.net --email you@example.com --deployment acme=acme.pem
```

The deployment's address is then `acme.relay.example.net`. Everything else, including serving more
deployments and running it without the script: [docs/running.md](docs/running.md).

## Use one

A node that nothing can connect to is added with the relay's name:

```sh
sudo decentai add sandbox --from <join text> --relay relay.example.net
```

In the DecentAI desktop app: **Lend this computer**, with the relay's name. For people to reach the
deployment: a way in of the type **relay** under Deployment › Ways in, with the relay's name.

## Tests

Python 3.13 or later, with `pytest` and `cryptography` (the tests make throwaway deployments and a CA;
the relay needs neither):

```sh
python -m pytest tests -q
```

They start a real relay on ports of its own choosing with `localhost` as its domain, real nodes of
throwaway deployments and a TLS server behind each, and check that a visitor reaches the node with the
node's certificate, that the relay never carries a plaintext byte, and that it refuses every node it
should.

## Licence

Copyright 2026 DECENT INTELLIGENCE ARTIFICIAL SERVICES. Licensed under the Apache License, Version 2.0
([LICENSE](LICENSE)). Security reports: [SECURITY.md](SECURITY.md). Contributions:
[CONTRIBUTING.md](CONTRIBUTING.md).
