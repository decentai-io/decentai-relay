# Running a relay

A DecentAI relay lets a DecentAI node that nothing can connect to be reached anyway: a sandbox on a
laptop at home, a runtime behind a company's firewall, or an edge on a computer with no public address,
which people then reach at the deployment's address on the relay. The node keeps one outgoing connection
to the relay; the relay passes each visitor's encrypted connection through it, unopened. How that works,
exactly: [the protocol](protocol.md).

A relay serves the deployments its operator chose, and nothing else. Anyone may run one: for their own
deployment, for their family's or company's, or for several.

## What it needs

- A small server with a public IPv4 address: 1 processor and 512 MB of memory are enough for many
  nodes; the relay copies bytes and does no encryption of its own except on its control connections.
  Any provider will do.
- Ports **80** and **443** open to the internet, and nothing else listening on them.
- A domain name you control, for example `relay.example.net`. A domain of its own (not a subdomain of
  your main site) is best: see [Let's Encrypt's limit](#lets-encrypts-limit).
- The roots file of each deployment it is to serve (below).

Bandwidth is what grows with use: every byte between a visitor and a node crosses the relay twice (in,
then out). Choose a provider whose price includes enough transfer.

## 1. DNS

Two records, both pointing at the server (and the same two as AAAA records if it has IPv6):

```
relay.example.net.      A   203.0.113.10
*.relay.example.net.    A   203.0.113.10
```

`relay.example.net` is the relay's own name: nodes connect to it. Every deployment it serves gets an
address under it, such as `acme.relay.example.net`.

## 2. The deployments it serves

A deployment is served when its **roots file** is in the relay's deployments directory, named
`<name>.pem`. The name is the deployment's address at the relay: `acme.pem` makes
`acme.relay.example.net`. It is one label of a host's name: letters, digits and inner hyphens.

The roots file is the two certificates of the deployment's roots: public, nothing secret. On any machine
of the deployment:

```sh
sudo decentai roots > acme.pem
```

Only nodes whose certificates were signed under those roots can use the relay, each only under its own
name. To stop serving a deployment, delete its file. The directory is read again within seconds of a
change, so neither needs a restart; a deployment no longer served has its tunnels closed.

## 3. Setting it up

### On Debian or Ubuntu: one script

On the server, as root, with the roots file copied there:

```sh
git clone https://github.com/decentai-io/decentai-relay.git
cd decentai-relay
sudo bash deploy/setup.sh relay.example.net --email you@example.com --deployment acme=acme.pem
```

It checks the DNS records, installs Docker and certbot, gets the relay's certificate from Let's
Encrypt and sets it to renew by itself, puts each deployment's roots file in
`/srv/relay/deployments/`, and starts the relay so that it restarts with the server. At the end it
prints each deployment's address.

| Option | |
|---|---|
| `--email ADDRESS` | Let's Encrypt writes there about the certificate. Without it, no account email. |
| `--deployment NAME=FILE` | Serve this deployment: `FILE` is its roots file. Give it once for each. |
| `--build` | Build the image from this checkout rather than fetching the published one. |
| `--image IMAGE` | Run another published version. |

Running it again is safe: the certificate and the deployments already served are kept.

### Anywhere else, by hand

The relay is one container. It needs a certificate for its own name only (never a wildcard): each
deployment's edge gets its own certificate for the deployment's address, through the relay.

1. Get the certificate, while port 80 is still free, for example with certbot:
   ```sh
   certbot certonly --standalone -d relay.example.net
   ```
   A DNS-01 plugin for your DNS provider works too, and needs neither port.
2. Put the certificate and its key where the relay reads them, readable by its user (10001), and each
   deployment's roots file beside them:
   ```sh
   mkdir -p /srv/relay/certs /srv/relay/deployments /srv/relay/data/acme
   install -m 0644 /etc/letsencrypt/live/relay.example.net/fullchain.pem /srv/relay/certs/relay.pem
   install -m 0600 /etc/letsencrypt/live/relay.example.net/privkey.pem   /srv/relay/certs/relay.key
   install -m 0644 acme.pem /srv/relay/deployments/acme.pem
   chown -R 10001:10001 /srv/relay
   ```
   Copy the certificate again after every renewal (a certbot `deploy` hook). The relay notices a changed
   file within a minute; no restart is needed.
3. Start it:
   ```sh
   docker run -d --name decentai-relay --restart unless-stopped \
     -p 443:443 -p 80:80 \
     -e RELAY_DOMAIN=relay.example.net \
     -e RELAY_CERT=/certs/relay.pem -e RELAY_KEY=/certs/relay.key \
     -v /srv/relay/certs:/certs:ro -v /srv/relay/deployments:/deployments:ro \
     -v /srv/relay/data:/data \
     ghcr.io/decentai-io/relay:2.1.0
   ```
   Or with [deploy/docker-compose.yml](../deploy/docker-compose.yml):
   `RELAY_DOMAIN=relay.example.net docker compose up -d`, with `certs/`, `deployments/` and `data/`
   beside it.

While the relay runs it answers certbot's HTTP-01 challenges for its own name from
`/data/acme/.well-known/acme-challenge/`, so `certbot renew --webroot -w /srv/relay/data/acme` renews
without stopping it. (`setup.sh` instead stops the relay for the few seconds of a renewal, which needs
no certbot reconfiguration.)

The image runs as user 10001 with no capabilities and binds 443 and 80 inside its container, which
Docker allows by default. With `--network host`, or an engine that does not allow it, map other ports
(`RELAY_PUBLIC_PORT`, `RELAY_HTTP_PORT`) or set `net.ipv4.ip_unprivileged_port_start=0`.

## 4. Using it

- **A node that nothing can connect to**, added with the relay's name:
  ```sh
  sudo decentai add sandbox --from <join text> --relay relay.example.net
  ```
  In the DecentAI desktop app: **Lend this computer**, with the relay's name. The node's address, for
  the other nodes, is the relay's.
- **People reaching the deployment**: as the root user, under Deployment › Ways in, a way in of the type
  **relay**, with the relay's name. Each edge holds its own tunnel, and gets its own certificate for the
  deployment's address, through the relay. The way in then shows the address, `acme.relay.example.net`.

## 5. Several machines

One machine serves many thousands of nodes. For more, or so that the relay goes on when a machine is lost,
run it on several machines behind the same domain, all alike, by hand or in a scaling group. Each node then
holds a tunnel at two of them, its *homes*, which are worked out from its name; a visitor that arrives at any
machine is passed to a home over the machines' own network
([the protocol, section 8](protocol.md#8-a-relay-of-several-machines)).

```
                     relay.example.net, *.relay.example.net
                                     │
                       a network load balancer, TCP 443
              ┌──────────────┬───────┴──────┬────────────────┐
          machine 1      machine 2      machine 3   …    machine 1000
              ▲              ▲     └── the peer port, between machines ──┘
              └──────┬───────┘
     a node's two tunnels, straight to its two homes, at their own addresses
```

Each machine needs:

- **The same certificate and key** for the relay's domain, and the same deployments directory. Get the
  certificate once, by DNS-01, and give it to every machine, from a secret store for example: HTTP-01
  would reach whichever machine the load balancer chose.
- **An address of its own that nodes reach**, on port 443: a public address. Nodes connect to their
  homes there, directly.
- **The list of machines**, `RELAY_MACHINES`: their addresses, comma-separated, or a DNS name whose
  addresses they are. A scaling group keeps such a name up to date: on AWS, with Cloud Map, or a
  lifecycle hook that writes a Route 53 record; in Kubernetes, a headless Service. Every machine reads the
  same list, and finds its own entry in it by `RELAY_MACHINE`. A name that resolves to the machines'
  private addresses inside their network keeps the traffic between them there.
- **The peer port**, `RELAY_PEER_PORT` (8443), open to the relay's other machines and to nothing else.

In front of them, the relay's domain and its wildcard point at a network load balancer that passes TCP on
unchanged (on AWS, an NLB with a TCP listener on 443; on Azure, a Load Balancer; on GCP, a passthrough
Network Load Balancer), or at every machine's address. A load balancer that ends TLS can't be used. Its
health check is a TCP connection to 443.

- **A machine that is lost loses nothing.** Each node it was home to still has its tunnel at its other
  home. Once the list drops the machine, that home tells the node its new homes, and the node opens a
  tunnel at the new one. Connections that went through the lost machine end, and are made again.
- **A machine that is added** becomes home to some nodes, which are told, and move to it.
- **Nodes must follow their homes.** A relay of several machines refuses a node that doesn't, such as one
  of engine 2.0.0, which can use a relay of one machine only.

## Settings

| Setting | |
|---|---|
| `RELAY_DOMAIN` | the relay's name (required) |
| `RELAY_CERT`, `RELAY_KEY` | PEM files of its certificate and key (required) |
| `RELAY_DEPLOYMENTS` | the directory of the deployments' roots files, one `<name>.pem` for each; `/deployments` |
| `RELAY_PUBLIC_PORT`, `RELAY_HTTP_PORT` | `443` and `80` |
| `RELAY_LISTEN` | the address both listen on; every address when unset |
| `RELAY_ACME` | certbot's webroot, served for the relay's own name; `/data/acme` |
| `RELAY_LOG` | the log's level; `INFO` |
| `RELAY_MACHINES` | every machine of the relay: their addresses as `host:port`, comma-separated, or a DNS name whose addresses they are, each at port 443, read again every 10 seconds. Unset: the relay is one machine. |
| `RELAY_MACHINE` | this machine's own entry in `RELAY_MACHINES` |
| `RELAY_PEER_PORT` | the port the machines pass visitors to each other on; `8443` |

## Keeping it

**Its log.** `docker logs decentai-relay` shows the deployments it serves, each tunnel's connection and
disconnection with its node and deployment, and each refusal (a certificate of no deployment served, a
name that isn't its own, a limit reached). It never shows a byte of anyone's traffic.

**Its state.** There is none to back up. What it serves is its deployments directory; who is connected
is in its memory alone, and every node opens its tunnel again by itself after a restart. Several machines
share their list, and nothing else.

**Updating.** Run a newer image with the same directories (`setup.sh --image …`, or `docker pull` and
recreate the container). Tunnels reconnect by themselves within a minute.

**From version 1.** A 1.x relay registered installs and gave each a secret; 2.0 serves deployments by
their roots instead, and keeps nothing. Engines before 2.0 can't use a 2.0 relay, and engines from 2.0
can't use a 1.x relay: upgrade the relay and the deployment together. `relay.db` and the keys file of
1.x are no longer read, and may be deleted.

## What it sees, and what it cannot

The relay reads the server name each connection asks for and passes the connection on, without ending
TLS. It sees who connects to which name, when, for how long and how many bytes; and each node's name,
deployment and address. It cannot see what is said: requests, answers, passwords and files are
encrypted between the visitor and the node, with a key the relay never has.

Between two nodes, TLS is mutually authenticated by the deployment's own roots, which the relay holds
no key of: it cannot stand in the middle. Whoever runs a relay does control its domain's DNS, and so
could have a public certificate issued for a deployment's address and stand between a browser and the
edge. Certificate Transparency logs would show such a certificate. That is the reason to use a relay
run by someone you trust, or your own.

## Let's Encrypt's limit

Each deployment's edge gets its own certificate for `<name>.<relay domain>`. Let's Encrypt allows 50
new certificates a week per *registered domain* (`example.net` for `relay.example.net`), shared with
everything else under that domain. A relay for many deployments should have a registered domain of its
own and be added to the [Public Suffix List](https://publicsuffix.org/), after which each address counts
on its own. Listing also keeps browsers from treating different deployments as one site for cookies.

## When something does not work

- **The script says the wildcard does not resolve.** Add `*.relay.example.net`, not only
  `relay.example.net`. DNS changes can take some minutes to be seen.
- **Let's Encrypt did not issue the certificate.** Port 80 must reach this server from the internet:
  check the provider's firewall as well as the server's.
- **A node says the relay refused it, or that its certificate wasn't taken.** Its deployment's roots
  file isn't in the deployments directory, or is another deployment's: compare it with
  `decentai roots` on a machine of the deployment. The relay's log says which.
- **A deployment's address shows a certificate error for a minute.** Its edge's certificate is being
  made; it takes up to a minute the first time.
