# Security

A relay is trusted to pass encrypted connections through without opening them, to serve only the nodes
of the deployments its operator chose, and to keep one node's name from being taken by another. A
weakness in any of these matters more than any other bug.

## Reporting a vulnerability

Please do not open a public issue for a security problem. Report it privately from the repository's
**Security** tab (*Report a vulnerability*), or email support@decentai.io, with a description, the
steps to reproduce, and the version or commit. You will get an acknowledgement within three days and a
fix or a plan before any public disclosure.

## What counts

- The relay terminating, reading or altering a connection for any host but its own name.
- A connection reaching a node other than the one that owns the name it asked for, or another
  deployment's edge than the address it asked for.
- A tunnel or a join accepted from anyone without a certificate that validates to the roots of a
  deployment the relay serves, or for a node name that isn't the hash of the certificate's key.
- Taking over another node's name or a deployment's address, or joining its streams.
- A byte of a stream written to the relay's log.
- One node, or anyone on the internet, stopping the relay from serving others with little effort.

## Out of scope

- What the relay's operator can do by controlling its domain's DNS (docs/protocol.md, section 6):
  that is a property of the design, and the reason to run one's own relay.
- Traffic volume: the relay sets no bandwidth quotas, by design.
