"""The relay: how a DecentAI node behind any NAT is reached from anywhere, end to end (docs/protocol.md).

    sni.py          the server name a TLS ClientHello asks for, read without ending TLS
    server.py       the public ports: :443 forwarded by its SNI, :80 sent to https
    passes.py       the issuer and its passes: made by the relay's operator, read by the relay
    issuers.py      the issuers it trusts, and the node that a certificate and its pass prove
    control.py      the control protocol: salam, ping, and the joins that carry streams
    machines.py     a relay of several machines: the list of them, each name's homes, the peer port
    __main__.py     the command line: python -m relay serves, configured from the environment; `issuer` and `pass`
                    make an issuer and its passes

It keeps nothing: whom it lets in is its issuers directory and the passes the nodes show, and who is connected is in
its memory alone.

docs/running.md describes running it.
"""

VERSION = "3.0.0"
