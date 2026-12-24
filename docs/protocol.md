# The DecentAI relay protocol, version 3

This document specifies the protocol between a DecentAI relay and the DecentAI nodes that use it. A relay
lets a node that has no public address (typically a computer behind NAT) be reached by the other nodes of
its deployment, and lets a deployment's edges be reached by people at a public name. The relay routes each
incoming TLS connection by its Server Name Indication (SNI) and forwards it, without terminating TLS, over
a connection the node opened. End-to-end TLS is kept between the visitor and the node.

A relay lets in only the DecentAIs its operator gave a *pass*: a certificate of the DecentAI's roots, signed
by an *issuer* that the relay trusts, which names the DecentAI's address at the relay. A node shows the pass
after its own certificate, and the relay checks the whole path with ordinary X.509 path validation. The
relay keeps no list of DecentAIs, holds no secret of theirs and no key of the issuer's, and keeps no state
of its own.

The key words MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119.

The reference implementation of the relay is this repository's `relay/`. The reference implementation of
the node's side is the DecentAI engine's `common/nodes/relay_protocol.py`.

## 1. Roles and names

- **Relay.** A server with a public address and a DNS name of its own, the *relay domain*, such as
  `relay.example.net`. It holds a publicly trusted certificate for the relay domain only. It may run on
  several *machines*, all alike, behind the one relay domain (section 9).
- **Operator.** Whoever runs the relay. The operator keeps one or more *issuers*, and decides which
  DecentAIs to let in by giving each a pass (section 2).
- **Deployment.** One DecentAI deployment, let in under a *deployment name* that its pass gives: one DNS
  label, `[a-z0-9]` with inner `-`, at most 63 characters. Its *roots* are the two root certificates of
  its private PKI, the `roots.pem` that each of its nodes holds; their *fingerprint* is the SHA-256 of
  their two DER encodings, concatenated in the order of their bytes, in lower-case hex.
- **Node.** A DecentAI node, holding a certificate issued by its deployment's signing certificate, which
  is issued by one of the two roots. Its *node name* is `<kind>-<id>.<kind>.decentai`, where `<id>` is the
  first 32 hex digits of the SHA-256 of its Ed25519 public key. Its certificate carries two DNS names, its
  node name and `<kind>.decentai`, and MAY carry a third, its *pool name*, `<pool>.pool.<kind>.decentai`,
  where `<pool>` is `[a-z0-9-]`, 1 to 50 characters. It carries no other.
- **Pool.** A group that a deployment puts some of its nodes in, for its own use. A relay gives a pool name
  no meaning: nothing is routed by it, and a tunnel never carries it.
- **Edge.** A node of the kind `edge`: the node that people reach a deployment by.
- **Visitor.** Anything that connects through the relay: another node of the deployment, by the node
  name; or a browser or a phone app, by the deployment's address.

A node is reached at these hosts:

| Host | Routed to |
|---|---|
| `<deployment name>.<relay domain>`, the deployment's *address* | one of the deployment's edges with a tunnel |
| a node name | that node |
| the relay domain itself | the relay's control server (section 4) |

Any other SNI, a host with no tunnel connected, and a ClientHello with no SNI, MUST be closed by the
relay without a response.

DNS for the relay domain MUST resolve both the relay domain and `*.<relay domain>` to the relay. Node
names need no DNS: a visitor that wants one connects to the relay's address and names it in SNI.

## 2. The issuer and the pass

### 2.1 The issuer

An issuer is an X.509 certificate authority of the operator's, with an Ed25519 key. The relay trusts the
issuers whose certificates are in its issuers directory; it MAY trust several, and every machine of a relay
trusts the same ones. Each certificate is:

| Field | Value |
|---|---|
| Subject, issuer | `CN=<relay domain> pass issuer`: it is self-signed |
| Public key | Ed25519 |
| `basicConstraints` | critical; CA; `pathLenConstraint` 2 |
| `keyUsage` | critical; `keyCertSign` alone |
| `nameConstraints` | critical; permitted DNS subtrees `<relay domain>` and `decentai`, and no other |
| `subjectKeyIdentifier` | from its public key |
| Validity | 10 years by default |

A relay MUST NOT trust an issuer whose name constraints permit another domain than its own and
`decentai`. The issuer's private key never needs to be on the relay: passes are issued wherever the
operator keeps it.

### 2.2 The pass

A pass lets one DecentAI in, under one deployment name. It is two certificates, one for each of the
DecentAI's roots, issued together by one issuer, with the same names and the same dates:

| Field | Value |
|---|---|
| Subject | the root's subject, exactly |
| Public key | the root's public key |
| `subjectKeyIdentifier` | the root's |
| Issuer, `authorityKeyIdentifier` | the issuer's subject, and its key's identifier |
| `basicConstraints` | critical; CA; `pathLenConstraint` 1 |
| `keyUsage` | critical; `keyCertSign` alone |
| `subjectAltName` | exactly one DNS name, `<deployment name>.<relay domain>`; and exactly one URI, `decentai:roots:<fingerprint>` |
| `nameConstraints` | critical; permitted DNS subtree `decentai`, and no other |
| Validity | from one minute before it is issued, for 365 days by default; never past the issuer's own end |

Because the pass has the root's subject and the root's key, the deployment's signing certificate, which the
root issued, is equally issued by the pass. Path validation (RFC 5280) then finds, for every node of the
deployment, without any change to its certificate:

```
the node's certificate → its signing certificate → the pass (its root, as the issuer certified it) → the issuer
```

The issuer's name constraints keep the pass to the relay's own domain; the pass's keep everything below it
to node names. A pass's URI names the DecentAI whichever of its two roots a node's path goes through, and is
the same in a renewed pass for the same roots.

A node MUST present, in its TLS Certificate message, its own certificate, its signing certificate, and both
certificates of its pass. It finds its address at the relay in the pass's DNS name.

There is no revocation: a pass is good until its end. An operator stops letting a DecentAI in sooner by
giving its name to another DecentAI (section 5.1), or by taking its issuer away, which ends every pass that
issuer signed. Passes SHOULD be issued for no longer than the operator means to commit to.

## 3. Transport

### 3.1 Port 443: routing by SNI

The relay accepts TCP on port 443 (configurable). For each connection it:

1. reads the first TLS record, which MUST be a handshake record carrying a ClientHello, within
   10 seconds and in at most 16 KiB; otherwise it closes the connection;
2. extracts the `server_name` extension's host name and lower-cases it;
3. routes by section 1, and forwards the ClientHello bytes, unchanged, followed by everything else the
   visitor sends, to the destination; and the destination's bytes back to the visitor. At a relay of
   several machines, a machine that holds no tunnel for the host forwards the connection to one that does
   (section 9.4).

The relay MUST NOT terminate TLS for any host but the relay domain. It cannot read, alter or inject
application data without being detected by the TLS session between the visitor and the node.

### 3.2 Port 80

The relay MAY answer plain HTTP on port 80. The reference relay answers:

- `GET /.well-known/acme-challenge/<token>` for the relay domain, from a local webroot, so the relay's
  own certificate can renew by HTTP-01;
- anything else with `301 Moved Permanently` to `https://` with the same host and path.

An edge's certificate for the deployment's address does not use port 80: it is obtained with the
TLS-ALPN-01 challenge (RFC 8737), which arrives on 443 and is forwarded to an edge like any other
connection.

## 4. The control channel

Control messages travel over TLS 1.3 to the relay domain on port 443.

- **The relay is authenticated** by its certificate for the relay domain. A node MUST verify it against
  the public Web PKI, or a trust store its operator configured.
- **The node is authenticated** by its own certificate, its signing certificate and its pass (section 2.2),
  which it MUST present. The relay MUST require a client certificate, and MUST verify the path to an issuer
  it trusts, with the usual X.509 path validation (RFC 5280), name constraints and validity included.
- **The relay then checks what path validation does not** (section 7): that the path is exactly four
  certificates; that its last is an issuer the relay trusts now; that the pass, the third, carries exactly
  one DNS name, `<deployment name>.<relay domain>` with a well-formed deployment name, and exactly one
  `decentai:roots:` URI; that the node's certificate carries the DNS names of section 1 and no other: its
  node name and `<kind>.decentai`, once each, and at most one pool name, of the same kind; and that `<id>`
  is the SHA-256 of the certificate's Ed25519 public key. A connection that fails any of these is refused.
- **Session resumption MUST NOT be used**: every control connection authenticates its node anew.

Messages are JSON objects, one per line, UTF-8, terminated by `\n`. A line MUST NOT exceed 64 KiB. Every
message has a string field `op`; the first message of a connection also has `"v": 3`. A receiver MUST
ignore fields it does not know. The first line of a connection MUST arrive within 10 seconds.

When the relay refuses anything it sends `{"op": "error", "error": "<reason>"}` and closes the
connection. Reasons are human-readable and not a stable interface. A connection refused by TLS itself,
such as one without a client certificate or without a pass the relay can follow to an issuer it trusts,
gets a TLS alert instead, or is only closed. With TLS 1.3 the client's certificate is checked after the
client's side of the handshake is done, so a node sees the refusal when it reads: a node SHOULD take a
connection closed before any answer to its `salam` as its pass not taken, and say so.

A control connection carries exactly one of: a tunnel (5.1) or a join (5.2).

## 5. Messages

### 5.1 The tunnel: salam

```
node  → {"op": "salam", "v": 3, "names": ["<node name>"], "follows_homes": true}
relay → {"op": "ready"}                                         for any node but an edge
relay → {"op": "ready", "address": "<deployment name>.<relay domain>"}     for an edge
relay → {"op": "homes", "homes": ["<machine>", "<machine>"]}     at a machine that isn't the node's home
```

`names` MUST be exactly the node's own name, the one its certificate proves. `follows_homes` says that the
node holds its tunnels where the relay tells it to, as section 9 says; a node SHOULD send it. A relay of
several machines adds `homes` to `ready`, and may answer `homes` instead (section 9.3); a relay of one
machine sends neither. On success the connection becomes the node's *tunnel* and stays open. If the node
already has a tunnel at that machine, the new one replaces it and the old one is closed: a node that
renewed its certificate, or was given a new pass, opens a new tunnel with it, and the old one goes. Each
edge of a deployment holds its own tunnel; a visitor to the deployment's address goes to one of them.

**A deployment name is one DecentAI's at a time.** The edges whose passes carry one fingerprint are one
DecentAI. When an edge's pass names a deployment name whose tunnels at that machine are another DecentAI's,
the pass that began later (its `notBefore`) holds the name: the relay closes the other DecentAI's tunnels for
it, or refuses the edge whose pass began earlier. So an operator who gives a name to another DecentAI moves
it, without a list of withdrawn passes.

On the tunnel:

- **Open.** For each visitor routed to the node the relay sends
  `{"op": "open", "stream": "<stream id>", "host": "<sni>"}`. The stream id is opaque, unguessable and
  single-use.
- **Liveness.** Each side sends `{"op": "ping"}` every 30 seconds and answers each with
  `{"op": "pong"}`. The relay drops a tunnel from which it has read nothing for 90 seconds.
- **The end of the certificate or the pass.** The relay closes a tunnel when the certificate it was opened
  with, or the pass, ends, whichever ends first; and when the issuer of its pass is no longer trusted. A node
  SHOULD open a new tunnel as soon as it has renewed its certificate or been given a new pass, so that this
  never happens while it runs.

A node SHOULD reconnect after losing its tunnel, with randomized exponential back-off capped at about
one minute.

### 5.2 Join

When the node receives `open`, it opens a **new** control connection to the same machine as the tunnel
that received it, with the same certificate and pass, and sends:

```
node → {"op": "join", "v": 3, "stream": "<stream id>"}
```

The relay sends no reply. From then on the connection carries raw bytes: the relay first writes the
ClientHello it read from the visitor, then copies bytes in both directions between the two connections
until either side closes. The node connects the stream to its own TLS port, which completes the handshake
with the visitor.

A join that does not arrive within 10 seconds of `open` causes the relay to close the visitor's
connection. A join for an unknown stream, or by a node other than the one the stream was opened to, is
refused.

## 6. Limits

The reference relay applies these per node, at each machine, to keep one node from exhausting the relay;
other relays MAY choose others.

| | |
|---|---|
| Streams open at once | 256 |
| Opens awaiting their join | 32 |
| Join deadline | 10 s |
| ClientHello deadline and size | 10 s, 16 KiB |
| Tunnel silence before it is dropped | 90 s |
| Control line | 64 KiB |

There are no quotas on bandwidth, duration or the number of nodes.

## 7. Security considerations

**Who may use the relay.** Only nodes of a DecentAI with a pass from an issuer the relay trusts, for as long
as the pass and the node's certificate last. A certificate is accepted only if its path validates through
the pass to such an issuer and passes the checks of section 4. Asking for a pass discloses nothing secret:
the roots are two public certificates, and a pass is public too. Taking an issuer away stops the relay
letting in anything it signed; the reference relay closes those tunnels within seconds.

**The issuer's key.** Whoever holds an issuer's private key can let any DecentAI in, under any name of the
relay domain, including one already given. It SHOULD be kept apart from the relay's own process, readable
by its operator alone. A key that may have been taken is dealt with by making a new issuer, putting it in
the issuers directory in the old one's place, and giving new passes to the DecentAIs that are to stay.

**Names cannot be taken over.** A DecentAI's registrar can sign any certificate, including one naming
another deployment's node. The relay therefore binds each node name to a key: the name's `<id>` is the
hash of the certificate's public key, and the relay checks it. Claiming a node name means holding the
private key whose hash it is. A deployment's address is bound by its pass to one DecentAI's roots: only an
edge whose certificate validates through that pass receives its connections, and of two DecentAIs given one
name, the later pass holds it (section 5.1). A pass can name nothing but an address of its issuer's relay,
and nothing below it but node names: path validation enforces both, by the name constraints of section 2.

**What the relay sees.** For each visitor: its IP address, the SNI, the time, the duration and the byte
counts. For each node: its node name, its deployment name, the issuer of its pass, its IP address, and
when it connected and left. It sees no application data, holds no node's private key nor any issuer's, and
keeps nothing on disk but its own certificate and its issuers' certificates.

**What the relay could do.** It can drop or delay connections, as any network can. It cannot read or
alter what passes between a visitor and a node: node-to-node TLS is mutually authenticated by the
deployment's own PKI, which a relay has no key of; a pass certifies the deployment's roots to the relay
alone, and the deployment's nodes never trust an issuer. The relay operator controls DNS for the relay
domain and could obtain a publicly trusted certificate for a deployment's address, and so intercept
browsers that visit it; such a certificate would appear in Certificate Transparency logs. Deployments that
do not trust a relay's operator should run their own relay.

**Denial of service.** The relay is a shared resource. Per-node limits (section 6) bound the harm one
node can do to the others. Visitors that open connections without completing a ClientHello are cut off
after 10 seconds. Control connections that present no certificate with a pass the relay can follow are
refused during the TLS handshake, before any line is read.

**Cookies and the Public Suffix List.** All deployments' addresses are subdomains of one relay domain.
Browsers treat them as one site for cookies unless the relay domain is on the Public Suffix List; a relay
serving deployments of mutually untrusting people SHOULD be listed there. Listing also gives each address
its own Let's Encrypt rate-limit bucket.

## 8. Versioning

This is version 3. Version 2 let a deployment in by its roots file, in a directory on the relay; version 1
by a name and a secret given at registration. Both are withdrawn: a version 3 relay MUST refuse their
messages, and a node of either has no pass to show. A relay MUST refuse a first message whose `v` it does
not speak. Fields and operations may be added in a later version only in ways a version 3 peer ignores
safely; anything else increments `v`.

## 9. A relay of several machines

A relay MAY run on several machines behind its one relay domain: to serve more nodes than one machine can,
and to go on when one is lost. Each machine holds the tunnels of the nodes it is *home* to, and forwards any
other visitor to a home. No machine keeps anything that another needs: what they share is the list of
machines, and nothing else.

### 9.1 The machines

- **Every machine serves the same relay domain**, with the same certificate, and trusts the same issuers.
- **Every machine has an address of its own**, `<host>:<port>`, at which nodes reach it directly, with TLS
  for the relay domain, as at the relay domain itself.
- **The relay domain resolves to the machines**, or to a load balancer that forwards each TCP connection to
  one of them unchanged. One that ends TLS can't be used.
- **Every machine knows the list of machines**: each machine's address, its own among them. The list may
  change at any time, and each machine reads it again at least every 10 seconds.

### 9.2 Homes

A connection's *key* is the name it is routed by: a node name, or a deployment's address. The key of a
node's tunnel is its node name; of an edge's, its deployment's address, so a deployment's edges share their
homes. A key's *homes* are the two machines of the list with the highest score:

```
score(key, machine) = SHA-256(key || "\n" || machine)      a 256-bit unsigned big-endian number
```

where `key` and `machine`, the machine's address as the list writes it, are lower-case UTF-8. With one
machine, it is home to every key. Every machine works out the same homes from the same list, and a change to
the list changes the homes of the keys that the machines added or removed are home to, and of no other.
Since two DecentAIs given one name share its homes, section 5.1's rule is applied at each of them alike.

### 9.3 Tunnels

1. **A node says it follows its homes**, with `"follows_homes": true` in its `salam`. A relay of several
   machines MUST refuse a `salam` without it.
2. **A machine that isn't one of the key's homes** answers `{"op": "homes", "homes": [...]}`, each home's
   address, and closes the connection. **One that is** answers `ready`, with `homes` in it too.
3. **The node holds one tunnel at each of its homes**, connecting to each one's address, and none
   elsewhere. It names the relay domain in SNI there, and verifies the machine's certificate for the relay
   domain, as at the relay domain itself.
4. **When the list changes**, a machine sends `{"op": "homes", "homes": [...]}` on each tunnel it holds whose
   key's homes changed, and closes those whose key it is no longer home to. The node opens a tunnel at each
   home it lacks, and closes any other.
5. **A node that has held no tunnel for a minute** asks again at the relay domain, which any machine
   answers.

### 9.4 Visitors

A visitor's connection may arrive at any machine.

1. **A machine that holds a tunnel for the connection's key** routes it as section 3.1 says.
2. **Any other forwards it to one of the key's homes but itself**, the highest score first, on the *peer
   port*: a PROXY protocol version 2 header with the visitor's address, then the visitor's bytes from its
   ClientHello on. A name that no tunnel could carry, neither a node name nor `<deployment name>.<relay
   domain>` with a well-formed deployment name, is closed, and never forwarded.
3. **A machine routes a connection from the peer port to its own tunnels alone**, and never forwards it
   again. With no tunnel for its key, it closes it, and the machine that forwarded it tries the next home,
   as long as no byte came back.

A join goes to the machine whose tunnel received the `open`, at that machine's own address, and so is never
forwarded.

### 9.5 When a machine is lost

Its tunnels and the connections through it end. Each node it was home to still has its tunnel at its other
home; once the list no longer names the lost machine, that home sends the node its new homes, and the node
opens a tunnel at the new one. A visitor whose connection ended connects again. What a node or a visitor
must not lose is resent at their own level: the relay carries nothing that it would have to resend.

### 9.6 Security considerations

- **The peer port carries only what a visitor could send.** A machine believes nothing that arrives there
  but the visitor's address in the PROXY header, which it writes in its log. So the peer port MUST be
  reachable by the relay's machines alone.
- **Every machine holds the relay domain's private key.** A machine taken is the relay's key taken, as for a
  relay of one machine. No machine needs an issuer's key.
- **Nobody chooses a home.** A node name is the hash of the node's public key, and a deployment's address
  is the name its pass gives, the relay operator's choice, so no node can place itself beside another to
  crowd it out.
