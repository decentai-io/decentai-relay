# Running a relay

A DecentAI relay lets a DecentAI node that nothing can connect to be reached anyway: a sandbox on a
laptop at home, a runtime behind a company's firewall, or an edge on a computer with no public address,
which people then reach at the DecentAI's address on the relay. The node keeps one outgoing connection to
the relay; the relay forwards each visitor's encrypted connection over it, unopened. How that works,
exactly: [the protocol](protocol.md).

A relay lets in the DecentAIs its operator gave a pass, and nothing else. Anyone may run one: for their
own DecentAI, for their family's or company's, or as a service for others.

## What it needs

- A small server with a public IPv4 address: 1 processor and 512 MB of memory are enough for many
  nodes; the relay copies bytes and does no encryption of its own except on its control connections.
  Any provider will do.
- Ports **80** and **443** open to the internet, and nothing else listening on them.
- A domain name you control, for example `relay.example.net`. A domain of its own (not a subdomain of
  your main site) is best: see [Let's Encrypt's limit](#lets-encrypts-limit).

Bandwidth is what grows with use: every byte between a visitor and a node crosses the relay twice (in,
then out). Choose a provider whose price includes enough transfer.

## 1. DNS

Two records, both pointing at the server (and the same two as AAAA records if it has IPv6):

```
relay.example.net.      A   203.0.113.10
*.relay.example.net.    A   203.0.113.10
```

`relay.example.net` is the relay's own name: nodes connect to it. Every DecentAI it lets in gets an
address under it, such as `acme.relay.example.net`.

## 2. Setting it up

### On Debian or Ubuntu: one script

On the server, as root:

```sh
git clone https://github.com/decentai-io/decentai-relay.git
cd decentai-relay
sudo bash deploy/setup.sh relay.example.net --email you@example.com
```

It checks the DNS records, installs Docker and certbot, gets the relay's certificate from Let's Encrypt
and sets it to renew by itself, makes the relay's **issuer** (below), and starts the relay so that it
restarts with the server. It also installs `relay-pass`, the command that gives a DecentAI its pass.

| Option | |
|---|---|
| `--email ADDRESS` | Let's Encrypt writes there about the certificate. Without it, no account email. |
| `--issuer FILE` | Trust this issuer, the `issuer.pem` that `relay issuer` made elsewhere, and make none here: for another machine of the same relay, or when passes are issued on your own site. |
| `--build` | Build the image from this checkout rather than fetching the published one. |
| `--image IMAGE` | Run another published version. |

Running it again is safe: the certificate and the issuer are kept.

### Anywhere else, by hand

The relay is one container. It needs a certificate for its own name only (never a wildcard): each
DecentAI's edge gets its own certificate for its address, through the relay.

1. Get the certificate, while port 80 is still free, for example with certbot:
   ```sh
   certbot certonly --standalone -d relay.example.net
   ```
   A DNS-01 plugin for your DNS provider works too, and needs neither port.
2. Make the issuer, where you will keep its key (any machine with Docker, or Python and `cryptography`):
   ```sh
   mkdir issuer && cd issuer
   docker run --rm --user "$(id -u)" --network none -v "$PWD:/issuer" -w /issuer \
     ghcr.io/decentai-io/relay:3.0.0 issuer --domain relay.example.net
   ```
   It writes `issuer.pem`, its certificate, and `issuer-key.pem`, its private key. Only the certificate
   goes to the relay.
3. Put the relay's certificate and key where it reads them, readable by its user (10001), and the issuer's
   certificate in its issuers directory:
   ```sh
   mkdir -p /srv/relay/certs /srv/relay/issuers /srv/relay/data/acme
   install -m 0644 /etc/letsencrypt/live/relay.example.net/fullchain.pem /srv/relay/certs/relay.pem
   install -m 0600 /etc/letsencrypt/live/relay.example.net/privkey.pem   /srv/relay/certs/relay.key
   install -m 0644 issuer.pem /srv/relay/issuers/issuer.pem
   chown -R 10001:10001 /srv/relay
   ```
   Copy the certificate again after every renewal (a certbot `deploy` hook). The relay notices a changed
   file within a minute; no restart is needed.
4. Start it:
   ```sh
   docker run -d --name decentai-relay --restart unless-stopped \
     -p 443:443 -p 80:80 \
     -e RELAY_DOMAIN=relay.example.net \
     -e RELAY_CERT=/certs/relay.pem -e RELAY_KEY=/certs/relay.key \
     -v /srv/relay/certs:/certs:ro -v /srv/relay/issuers:/issuers:ro \
     -v /srv/relay/data:/data \
     ghcr.io/decentai-io/relay:3.0.0
   ```
   Or with [deploy/docker-compose.yml](../deploy/docker-compose.yml):
   `RELAY_DOMAIN=relay.example.net docker compose up -d`, with `certs/`, `issuers/` and `data/` beside it.

While the relay runs it answers certbot's HTTP-01 challenges for its own name from
`/data/acme/.well-known/acme-challenge/`, so `certbot renew --webroot -w /srv/relay/data/acme` renews
without stopping it. (`setup.sh` instead stops the relay for the few seconds of a renewal, which needs
no certbot reconfiguration.)

The image runs as user 10001 with no capabilities and binds 443 and 80 inside its container, which
Docker allows by default. With `--network host`, or an engine that does not allow it, map other ports
(`RELAY_PUBLIC_PORT`, `RELAY_HTTP_PORT`) or set `net.ipv4.ip_unprivileged_port_start=0`.

## 3. Letting a DecentAI in

A DecentAI is let in by a **pass**: a certificate of its roots, signed by the relay's issuer, which gives
it a name at the relay. The relay checks the pass each time one of its nodes connects, and keeps no list:
the pass is the whole decision. Four steps:

1. **The DecentAI's root user copies its roots**, on Deployment › Ways in, and sends them to you. They are
   two public certificates, nothing secret (`sudo decentai roots` prints the same on any machine of it).
2. **You save them in a file** on the server, such as `acme-roots.pem`, and choose the DecentAI's name:
   one label of a host's name, letters, digits and inner hyphens, such as `acme`.
3. **You print its pass**:
   ```sh
   sudo relay-pass acme acme-roots.pem
   ```
   It lasts a year; a third argument gives another number of days. Where the issuer's key is kept elsewhere,
   the same from the image, beside `issuer.pem` and `issuer-key.pem`: `docker run --rm --user "$(id -u)"
   --network none -v "$PWD:/work" -w /work ghcr.io/decentai-io/relay:3.0.0 pass --roots acme-roots.pem
   --name acme`.
4. **You send the pass back.** The root user pastes it on Ways in, as a way in of the type **relay**. The
   way in is then `acme.relay.example.net`.

A pass is public: it lets in only the DecentAI whose roots it certifies, under the name it gives. A
service may issue passes from its own site, with `relay.passes.issue()` from this repository.

**Renewing.** Before a pass ends, give the DecentAI a new one the same way: its root user is told two
weeks before. Nodes take the new pass without a gap.

**Stopping.** A pass can't be withdrawn before its end. To stop letting a DecentAI in sooner, give its
name to another DecentAI (the later pass holds a name), or replace the issuer: every pass it signed then
ends. For that reason, issue passes for no longer than you mean to commit to.

**The issuer's key.** Whoever has it can let any DecentAI in. `setup.sh` keeps it in
`/srv/relay/issuer/issuer-key.pem`, which only root can read; the relay itself never reads it. Keep a copy
somewhere safe. If it may have been taken: make a new issuer, put its `issuer.pem` in the issuers
directory in the old one's place, and give new passes to the DecentAIs that are to stay.

## 4. Using it

- **People reaching a DecentAI**: as its root user, under Deployment › Ways in, a way in of the type
  **relay**, with its pass. Each edge holds its own tunnel, and gets its own certificate for the
  DecentAI's address, through the relay.
- **A node that nothing can connect to**, added with the DecentAI's pass, saved in a file on that machine:
  ```sh
  sudo decentai add sandbox --from <join text> --relay-pass acme-pass.pem
  ```
  The node's address, for the other nodes, is the relay's.

## 5. Several machines

One machine serves many thousands of nodes. For more, or so that the relay goes on when a machine is lost,
run it on several machines behind the same domain, all alike, by hand or in a scaling group. Each node then
holds a tunnel at two of them, its *homes*, which are worked out from its name; a visitor that arrives at any
machine is forwarded to a home over the machines' own network
([the protocol, section 9](protocol.md#9-a-relay-of-several-machines)).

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

- **The same certificate and key** for the relay's domain, and the **same issuers**. Get the certificate
  once, by DNS-01, and give it to every machine, from a secret store for example: HTTP-01 would reach
  whichever machine the load balancer chose. Give every machine the same `issuer.pem`
  (`setup.sh --issuer issuer.pem`); no machine needs the issuer's key.
- **An address of its own that nodes reach**, on port 443: a public address. Nodes connect to their
  homes there, directly.
- **The list of machines**, `RELAY_MACHINES`: their addresses, comma-separated, or a DNS name whose
  addresses they are. A scaling group keeps such a name up to date: on AWS, with Cloud Map, or a
  lifecycle hook that writes a Route 53 record; in Kubernetes, a headless Service. Every machine reads the
  same list, and finds its own entry in it by `RELAY_MACHINE`. A name that resolves to the machines'
  private addresses inside their network keeps the traffic between them there.
- **The peer port**, `RELAY_PEER_PORT` (8443), open to the relay's other machines and to nothing else.

In front of them, the relay's domain and its wildcard point at a network load balancer that forwards TCP
unchanged (on AWS, an NLB with a TCP listener on 443; on Azure, a Load Balancer; on GCP, a passthrough
Network Load Balancer), or at every machine's address. A load balancer that ends TLS can't be used. Its
health check is a TCP connection to 443.

- **A machine that is lost loses nothing.** Each node it was home to still has its tunnel at its other
  home. Once the list drops the machine, that home tells the node its new homes, and the node opens a
  tunnel at the new one. Connections that went through the lost machine end, and are made again.
- **A machine that is added** becomes home to some nodes, which are told, and move to it.

## Settings

| Setting | |
|---|---|
| `RELAY_DOMAIN` | the relay's name (required) |
| `RELAY_CERT`, `RELAY_KEY` | PEM files of its certificate and key (required) |
| `RELAY_ISSUERS` | the directory of the issuers' certificates it trusts, one file each, read again within seconds of a change; `/issuers` |
| `RELAY_PUBLIC_PORT`, `RELAY_HTTP_PORT` | `443` and `80` |
| `RELAY_LISTEN` | the address both listen on; every address when unset |
| `RELAY_ACME` | certbot's webroot, served for the relay's own name; `/data/acme` |
| `RELAY_LOG` | the log's level; `INFO` |
| `RELAY_MACHINES` | every machine of the relay: their addresses as `host:port`, comma-separated, or a DNS name whose addresses they are, each at port 443, read again every 10 seconds. Unset: the relay is one machine. |
| `RELAY_MACHINE` | this machine's own entry in `RELAY_MACHINES` |
| `RELAY_PEER_PORT` | the port the machines forward visitors to each other on; `8443` |

## Keeping it

**Its log.** `docker logs decentai-relay` shows the issuers it trusts, each tunnel's connection and
disconnection with its node and DecentAI's name, and each refusal (a pass it can't follow to its issuers, a
name that isn't the node's own, a name held by a later pass, a limit reached). It never shows a byte of
anyone's traffic.

**Its state.** There is none to back up but the issuer's key, if it is kept there. Whom it lets in is its
issuers directory and the passes the nodes show; who is connected is in its memory alone, and every node
opens its tunnel again by itself after a restart. Several machines share their list, and nothing else.

**Updating.** Run a newer image with the same directories (`setup.sh --image …`, or `docker pull` and
recreate the container). Tunnels reconnect by themselves within a minute.

**From version 2.** A 2.x relay let a deployment in by its roots file, in its deployments directory; 3.0
lets a DecentAI in by its pass instead. Engines before 2.3.0 can't use a 3.0 relay, and engines from 2.3.0
can't use a 2.x relay: upgrade the relay and the DecentAIs together. Run `setup.sh` again for the issuer,
and give each DecentAI that was served a pass under the name it had, so its address stays. The deployments
directory is no longer read, and may be deleted.

## What it sees, and what it cannot

The relay reads the server name each connection asks for and forwards the connection, without ending
TLS. It sees who connects to which name, when, for how long and how many bytes; and each node's name,
DecentAI's name and address. It cannot see what is said: requests, answers, passwords and files are
encrypted between the visitor and the node, with a key the relay never has.

Between two nodes, TLS is mutually authenticated by the DecentAI's own roots, which the relay holds no
key of: it cannot stand in the middle. A pass certifies those roots to the relay alone; the DecentAI's own
nodes never trust the issuer. Whoever runs a relay does control its domain's DNS, and so could have a
public certificate issued for a DecentAI's address and stand between a browser and the edge. Certificate
Transparency logs would show such a certificate. That is the reason to use a relay run by someone you
trust, or your own.

## Let's Encrypt's limit

Each DecentAI's edge gets its own certificate for `<name>.<relay domain>`. Let's Encrypt allows 50 new
certificates a week per *registered domain* (`example.net` for `relay.example.net`), shared with
everything else under that domain. A relay for many DecentAIs should have a registered domain of its own
and be added to the [Public Suffix List](https://publicsuffix.org/), after which each address counts on
its own. Listing also keeps browsers from treating different DecentAIs as one site for cookies.

## When something does not work

- **The script says the wildcard does not resolve.** Add `*.relay.example.net`, not only
  `relay.example.net`. DNS changes can take some minutes to be seen.
- **Let's Encrypt did not issue the certificate.** Port 80 must reach this server from the internet:
  check the provider's firewall as well as the server's.
- **A node says the relay didn't take its pass.** The relay's log says why. Most often: the pass ended; it
  is from an issuer that isn't in the issuers directory; or the DecentAI was set up again, which gave it
  new roots, and so needs a new pass.
- **An edge says its name is held by a later pass.** The name was given to another DecentAI after this
  one's pass: give this one a new pass, under another name or the same.
- **A DecentAI's address shows a certificate error for a minute.** Its edge's certificate is being made;
  it takes up to a minute the first time.
