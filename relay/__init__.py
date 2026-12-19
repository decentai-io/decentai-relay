"""The relay: how a DecentAI node behind any NAT is reached from anywhere, end to end (docs/protocol.md).

    sni.py          the server name a TLS ClientHello asks for, read without ending TLS
    server.py       the public ports: :443 passed on by its SNI, :80 sent to https
    deployments.py  the deployments it serves, by their roots, and the node a certificate proves
    control.py      the control protocol: salam, ping, and the joins that carry streams
    machines.py     a relay of several machines: the list of them, each name's homes, the peer port
    __main__.py     the command line: python -m relay, configured from the environment

It keeps nothing: what it serves is its deployments directory, and who is connected is in its memory alone.

docs/running.md describes running it.
"""

VERSION = "2.0.0"
