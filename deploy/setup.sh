#!/usr/bin/env bash
# A DecentAI relay on a fresh Debian or Ubuntu server, in one go (docs/running.md).
#
#   sudo bash setup.sh relay.example.net [--email you@example.com] [--issuer ISSUER_FILE]
#                                        [--image IMAGE | --build]
#
# Before running it: point relay.example.net and *.relay.example.net at this server (A records, and
# AAAA where it has IPv6), and let ports 80 and 443 in. It then:
#   1. installs Docker and certbot from the system's packages;
#   2. gets a Let's Encrypt certificate for the relay's own name (never a wildcard), and renews it by
#      itself, stopping the relay for the few seconds a renewal takes;
#   3. makes the relay's issuer, which lets DecentAIs in by passes: its key in /srv/relay/issuer/, which
#      only root can read and the relay never sees. With --issuer, it trusts that issuer instead (the
#      issuer.pem of another machine of the relay, or of the operator's own site) and makes none;
#   4. starts the relay, which restarts with the server;
#   5. installs relay-pass, which prints a pass: sudo relay-pass NAME ROOTS_FILE [DAYS].
# A DecentAI's roots are on its Deployment > Ways in page; its pass goes back there, and its address is
# NAME.relay.example.net. Running this again is safe: it keeps the certificate and the issuer.
set -euo pipefail

DOMAIN=""
EMAIL=""
ISSUER=""
IMAGE="ghcr.io/decentai-io/relay:3.0.0"
BUILD="no"
HOME_DIR="/srv/relay"
NAME="decentai-relay"

say() { printf '\n== %s\n' "$*"; }
fail() { printf '\nSetup stopped: %s\n' "$*" >&2; exit 1; }

while [ $# -gt 0 ]; do
  case "$1" in
    --email) EMAIL="${2:-}"; shift 2 ;;
    --issuer) ISSUER="${2:-}"; shift 2 ;;
    --image) IMAGE="${2:-}"; shift 2 ;;
    --build) BUILD="yes"; shift ;;
    -h|--help) sed -n '2,19p' "$0"; exit 0 ;;
    -*) fail "unknown option $1 (see --help)" ;;
    *) DOMAIN="$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')"; shift ;;
  esac
done

[ -n "$DOMAIN" ] || fail "name the relay: sudo bash setup.sh relay.example.net"
grep -Eq '^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$' <<< "$DOMAIN" \
  || fail "'$DOMAIN' is not a domain name"
[ "$(id -u)" = 0 ] || fail "run it as root: sudo bash setup.sh $DOMAIN"
command -v apt-get >/dev/null || fail "this script is for Debian and Ubuntu; docs/running.md says how to run the relay elsewhere"
if [ -n "$ISSUER" ]; then
  [ -f "$ISSUER" ] || fail "--issuer $ISSUER: no such file"
  [ "$(grep -c 'BEGIN CERTIFICATE' "$ISSUER")" = 1 ] \
    || fail "--issuer $ISSUER: an issuer's file holds one certificate, the issuer.pem that \`relay issuer\` made"
fi

say "Checking DNS for $DOMAIN and *.$DOMAIN"
own=$(getent ahosts "$DOMAIN" | awk '{print $1}' | sort -u | tr '\n' ' ' || true)
probe="dns-check-$RANDOM.$DOMAIN"
wild=$(getent ahosts "$probe" | awk '{print $1}' | sort -u | tr '\n' ' ' || true)
[ -n "$own" ] || fail "$DOMAIN does not resolve yet. Add an A record for it pointing at this server, wait a few minutes, and run this again."
[ -n "$wild" ] || fail "*.$DOMAIN does not resolve yet ($probe has no address). Add a wildcard A record for *.$DOMAIN pointing at this server, and run this again."
echo "$DOMAIN -> $own"
echo "*.$DOMAIN -> $wild"
[ "$own" = "$wild" ] || echo "Warning: the two resolve to different addresses. Both must be this server."

say "Installing Docker and certbot"
export DEBIAN_FRONTEND=noninteractive
apt-get update -q
apt-get install -y -q docker.io certbot openssl
systemctl enable --now docker >/dev/null 2>&1 || true

mkdir -p "$HOME_DIR/certs" "$HOME_DIR/issuers" "$HOME_DIR/data/acme"

if [ "$BUILD" = yes ]; then
  here="$(cd "$(dirname "$0")/.." && pwd)"
  [ -f "$here/Dockerfile" ] || fail "--build runs from a checkout of decentai-relay: no Dockerfile in $here"
  say "Building the relay's image from $here"
  docker build -t decentai-relay:local "$here"
  IMAGE="decentai-relay:local"
else
  say "Fetching $IMAGE"
  docker pull "$IMAGE"
fi

say "The relay's certificate"
# The relay holds 80 while it runs; certbot needs it for the few seconds of a renewal.
mkdir -p /etc/letsencrypt/renewal-hooks/pre /etc/letsencrypt/renewal-hooks/post /etc/letsencrypt/renewal-hooks/deploy
cat > /etc/letsencrypt/renewal-hooks/pre/decentai-relay.sh <<EOF
#!/bin/sh
docker stop $NAME >/dev/null 2>&1 || true
EOF
cat > /etc/letsencrypt/renewal-hooks/post/decentai-relay.sh <<EOF
#!/bin/sh
docker start $NAME >/dev/null 2>&1 || true
EOF
# Copies a new certificate where the relay reads it (it notices within a minute), readable by its user.
cat > /etc/letsencrypt/renewal-hooks/deploy/decentai-relay.sh <<EOF
#!/bin/sh
[ "\$RENEWED_LINEAGE" = "/etc/letsencrypt/live/$DOMAIN" ] || exit 0
install -m 0644 -o 10001 -g 10001 "\$RENEWED_LINEAGE/fullchain.pem" $HOME_DIR/certs/relay.pem
install -m 0600 -o 10001 -g 10001 "\$RENEWED_LINEAGE/privkey.pem"   $HOME_DIR/certs/relay.key
EOF
chmod +x /etc/letsencrypt/renewal-hooks/*/decentai-relay.sh

if [ ! -f "/etc/letsencrypt/live/$DOMAIN/fullchain.pem" ]; then
  docker stop "$NAME" >/dev/null 2>&1 || true
  if [ -n "$EMAIL" ]; then account=(-m "$EMAIL"); else account=(--register-unsafely-without-email); fi
  certbot certonly --standalone --non-interactive --agree-tos "${account[@]}" -d "$DOMAIN" \
    || fail "Let's Encrypt did not issue the certificate. Is port 80 open to the internet, and does $DOMAIN point here?"
fi
RENEWED_LINEAGE="/etc/letsencrypt/live/$DOMAIN" sh /etc/letsencrypt/renewal-hooks/deploy/decentai-relay.sh

say "The relay's issuer"
if [ -n "$ISSUER" ]; then
  install -m 0644 "$ISSUER" "$HOME_DIR/issuers/issuer.pem"
  echo "It trusts the issuer in $ISSUER. Passes are issued where that issuer's key is kept."
elif [ -f "$HOME_DIR/issuer/issuer-key.pem" ]; then
  echo "It keeps the issuer made before: $HOME_DIR/issuer/."
else
  mkdir -p "$HOME_DIR/issuer"
  chmod 0700 "$HOME_DIR/issuer"
  docker run --rm --user 0 --network none -v "$HOME_DIR/issuer:/issuer" -w /issuer "$IMAGE" issuer --domain "$DOMAIN" \
    >/dev/null || fail "the issuer could not be made"
  chmod 0600 "$HOME_DIR/issuer/issuer-key.pem"
  install -m 0644 "$HOME_DIR/issuer/issuer.pem" "$HOME_DIR/issuers/issuer.pem"
  echo "Made. Its key is $HOME_DIR/issuer/issuer-key.pem, which only root can read: whoever has it can let"
  echo "DecentAIs into the relay. Keep a copy of it somewhere safe."
fi
chown -R 10001:10001 "$HOME_DIR/certs" "$HOME_DIR/issuers" "$HOME_DIR/data"

# relay-pass: prints a pass from the issuer kept here. Not there when the trusted issuer's key is kept elsewhere.
KEPT_HERE="no"
if [ -f "$HOME_DIR/issuer/issuer-key.pem" ] && cmp -s "$HOME_DIR/issuer/issuer.pem" "$HOME_DIR/issuers/issuer.pem"; then
  KEPT_HERE="yes"
fi
rm -f /usr/local/bin/relay-pass
if [ "$KEPT_HERE" = yes ]; then
  cat > /usr/local/bin/relay-pass <<PASS
#!/bin/sh
# Prints a pass for a DecentAI, from the relay's issuer: sudo relay-pass NAME ROOTS_FILE [DAYS]
# ROOTS_FILE holds the roots that the DecentAI's Deployment > Ways in page copies. Its address: NAME.$DOMAIN.
set -eu
[ \$# -ge 2 ] || { echo "sudo relay-pass NAME ROOTS_FILE [DAYS]" >&2; exit 2; }
[ -f "\$2" ] || { echo "\$2: no such file" >&2; exit 1; }
roots=\$(realpath "\$2")
exec docker run --rm --user 0 --network none -v $HOME_DIR/issuer:/issuer:ro -v "\$roots:/roots.pem:ro" \\
  $IMAGE pass --issuer /issuer/issuer.pem --key /issuer/issuer-key.pem --roots /roots.pem \\
  --name "\$1" --days "\${3:-365}"
PASS
  chmod 0755 /usr/local/bin/relay-pass
fi

say "Starting the relay"
docker rm -f "$NAME" >/dev/null 2>&1 || true
docker run -d --name "$NAME" --restart unless-stopped \
  -p 443:443 -p 80:80 \
  -e RELAY_DOMAIN="$DOMAIN" \
  -e RELAY_CERT=/certs/relay.pem -e RELAY_KEY=/certs/relay.key \
  -v "$HOME_DIR/certs:/certs:ro" \
  -v "$HOME_DIR/issuers:/issuers:ro" \
  -v "$HOME_DIR/data:/data" \
  "$IMAGE" >/dev/null

for _ in $(seq 1 20); do
  if echo | openssl s_client -connect 127.0.0.1:443 -servername "$DOMAIN" >/dev/null 2>&1; then
    break
  fi
  sleep 1
done
shown=$(echo | openssl s_client -connect 127.0.0.1:443 -servername "$DOMAIN" 2>/dev/null || true)
grep -q "BEGIN CERTIFICATE" <<< "$shown" \
  || { docker logs --tail 30 "$NAME" >&2; fail "the relay did not answer on 443"; }

say "Done"
echo "The relay is $DOMAIN. To let a DecentAI in:"
echo "  1. Its root user copies its roots on Deployment > Ways in, and sends them to you."
echo "  2. Save them here in a file, such as acme-roots.pem, and choose its name, such as acme."
if [ "$KEPT_HERE" = yes ]; then
  echo "  3. sudo relay-pass acme acme-roots.pem   prints its pass, for a year (a third argument: days)."
else
  echo "  3. Issue its pass where the issuer's key is kept: python -m relay pass --roots acme-roots.pem --name acme"
fi
echo "  4. Send the pass back. Pasted on its Ways in page, it makes the way in acme.$DOMAIN."
echo "Its log: docker logs $NAME"
