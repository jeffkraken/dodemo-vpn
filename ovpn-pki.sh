#!/usr/bin/env bash
# ovpn-pki.sh — one-file PKI & config builder for OpenVPN (EC P-256)
# Creates a small CA, server cert for "vpn-node-1", client certs, CRL, and ready configs.
# Uses IP SAN for the server (no FQDN).
#
# Dependencies: bash, openssl, grep, sed, awk, date, uname; openvpn (for --genkey)
# Safe defaults: EC keys, SHA-256, 825d leaf certs, tls-crypt.
# Files live under ./openvpn-pki by default (override with --pki-dir).
#
# USAGE EXAMPLES (run as a normal user; sudo only when copying to /etc):
#   ./ovpn-pki.sh init --server-ip 203.0.113.10
#   ./ovpn-pki.sh add-client alice
#   ./ovpn-pki.sh add-client bob
#   ./ovpn-pki.sh make-server-conf    # writes server.conf
#   ./ovpn-pki.sh make-client-ovpn alice --remote 203.0.113.10 --port 1194 > alice.ovpn
#   ./ovpn-pki.sh revoke-client bob   # revoke and update CRL
#   ./ovpn-pki.sh help
#
set -euo pipefail

SCRIPT_NAME="$(basename "$0")"
PKI_DIR="${PKI_DIR:-./openvpn-pki}"
SERVER_CN="vpn-node-1"
SERVER_IP=""
REMOTE_ADDR_DEFAULT=""
OVPN_PORT_DEFAULT="1194"
DAYS_LEAF="${DAYS_LEAF:-825}"
DAYS_CA="${DAYS_CA:-3650}" # 10 years
OPENSSL_CONF=""

bold() { printf '\033[1m%s\033[0m\n' "$*"; }
err()  { printf '\033[31m%s\033[0m\n' "ERROR: $*" >&2; }
note() { printf '\033[36m%s\033[0m\n' "$*"; }

require_bins() {
  local missing=()
  for b in openssl awk sed grep uname date; do
    command -v "$b" >/dev/null 2>&1 || missing+=("$b")
  done
  if ! command -v openvpn >/dev/null 2>&1; then
    note "openvpn not found; will skip tls-crypt key unless present."
  fi
  if ((${#missing[@]})); then
    err "Missing tools: ${missing[*]}"
    exit 1
  fi
}

usage() {
  cat <<EOF
$SCRIPT_NAME — OpenVPN mini-CA + configs (EC)

Commands:
  init --server-ip <IPv4|IPv6> [--pki-dir <dir>]
       Initializes PKI, creates CA, server key/cert (CN=$SERVER_CN), tls-crypt.key, CRL.
       Uses IP SAN for server certificate.

  add-client <name> [--pki-dir <dir>]
       Issues client key/cert for given name (CN=<name>).

  revoke-client <name> [--pki-dir <dir>]
       Revokes the named client and regenerates CRL.

  make-server-conf [--pki-dir <dir>] [--port <n>]
       Writes server.conf using generated artifacts.

  make-client-ovpn <name> --remote <IP> [--port <n>] [--pki-dir <dir>]
       Prints an inline client .ovpn for the named client to stdout.

  paths [--pki-dir <dir>]
       Show where key files live.

  help
       Show this help.

Environment overrides:
  PKI_DIR (default: ./openvpn-pki)
  DAYS_CA (default: $DAYS_CA)
  DAYS_LEAF (default: $DAYS_LEAF)
EOF
}

# Create directory tree and base index/serial
pki_layout() {
  mkdir -p "$PKI_DIR"/{certs,crl,newcerts,private,reqs,output}
  chmod 700 "$PKI_DIR/private"
  : > "$PKI_DIR/index.txt" || true
  [[ -s "$PKI_DIR/index.txt" ]] || : > "$PKI_DIR/index.txt"
  [[ -f "$PKI_DIR/serial" ]] || echo 1000 > "$PKI_DIR/serial"
  [[ -f "$PKI_DIR/crlnumber" ]] || echo 1000 > "$PKI_DIR/crlnumber"
}

# Build a minimal openssl.cnf with SAN for server IP
write_openssl_cnf() {
  OPENSSL_CONF="$PKI_DIR/openssl.cnf"
  cat > "$OPENSSL_CONF" <<EOF
[ ca ]
default_ca = CA_default

[ CA_default ]
dir               = $PKI_DIR
certs             = \$dir/certs
crl_dir           = \$dir/crl
new_certs_dir     = \$dir/newcerts
database          = \$dir/index.txt
serial            = \$dir/serial
crlnumber         = \$dir/crlnumber
private_key       = \$dir/private/ca.key
certificate       = \$dir/certs/ca.crt
default_md        = sha256
policy            = policy_loose
email_in_dn       = no
unique_subject    = no
default_days      = $DAYS_LEAF
copy_extensions   = copy
crl_extensions    = crl_ext

[ policy_loose ]
countryName             = optional
stateOrProvinceName     = optional
localityName            = optional
organizationName        = optional
organizationalUnitName  = optional
commonName              = supplied

[ req ]
default_bits        = 2048
default_md          = sha256
prompt              = no
distinguished_name  = dn

[ dn ]
CN = placeholder

[ v3_ca ]
basicConstraints = critical, CA:true, pathlen:0
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always,issuer

[ server_cert ]
basicConstraints = CA:false
keyUsage = critical, digitalSignature, keyEncipherment, keyAgreement
extendedKeyUsage = serverAuth
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid,issuer
subjectAltName = @alt_names

[ client_cert ]
basicConstraints = CA:false
keyUsage = critical, digitalSignature, keyEncipherment, keyAgreement
extendedKeyUsage = clientAuth
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid,issuer

[ alt_names ]
IP.1 = ${SERVER_IP}

[ crl_ext ]
authorityKeyIdentifier = keyid:always
EOF
}

gen_ca() {
  [[ -f "$PKI_DIR/private/ca.key" ]] && { note "CA already exists, skipping."; return; }
  note "Generating CA (EC P-256)…"
  umask 077
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$PKI_DIR/private/ca.key"
  openssl req -x509 -new -sha256 \
    -key "$PKI_DIR/private/ca.key" -days "$DAYS_CA" \
    -subj "/CN=My-OpenVPN-CA" \
    -extensions v3_ca -config "$OPENSSL_CONF" \
    -out "$PKI_DIR/certs/ca.crt"
}

gen_server() {
  [[ -f "$PKI_DIR/private/server.key" ]] && { note "Server key exists, skipping."; } || {
    note "Generating server key…"
    umask 077
    openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$PKI_DIR/private/server.key"
  }
  [[ -f "$PKI_DIR/reqs/server.csr" ]] || {
    note "Generating server CSR (CN=$SERVER_CN)…"
    openssl req -new -sha256 \
      -key "$PKI_DIR/private/server.key" \
      -subj "/CN=${SERVER_CN}" \
      -out "$PKI_DIR/reqs/server.csr"
  }
  note "Signing server certificate with SAN IP=${SERVER_IP} …"
  openssl ca -batch -config "$OPENSSL_CONF" \
    -extensions server_cert -days "$DAYS_LEAF" \
    -in "$PKI_DIR/reqs/server.csr" -out "$PKI_DIR/certs/server.crt"
}

gen_tlscrypt() {
  if [[ -f "$PKI_DIR/tls-crypt.key" ]]; then
    note "tls-crypt.key exists, skipping."
  else
    if command -v openvpn >/dev/null 2>&1; then
      note "Generating tls-crypt.key…"
      umask 077
      openvpn --genkey secret "$PKI_DIR/tls-crypt.key"
    else
      err "openvpn binary not found; cannot create tls-crypt.key automatically. You can copy one later to $PKI_DIR/tls-crypt.key"
    fi
  fi
}

gen_crl() {
  note "Generating initial CRL…"
  openssl ca -gencrl -config "$OPENSSL_CONF" -out "$PKI_DIR/crl/ca.crl"
}

add_client() {
  local name="$1"
  [[ -n "$name" ]] || { err "Client name required"; exit 1; }
  local key="$PKI_DIR/private/${name}.key"
  local csr="$PKI_DIR/reqs/${name}.csr"
  local crt="$PKI_DIR/certs/${name}.crt"

  if [[ -f "$crt" ]]; then
    err "Client ${name} already exists: $crt"
    exit 1
  fi

  note "Creating client '$name' (EC P-256)…"
  umask 077
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$key"
  openssl req -new -sha256 -key "$key" -subj "/CN=${name}" -out "$csr"
  openssl ca -batch -config "$OPENSSL_CONF" \
    -extensions client_cert -days "$DAYS_LEAF" \
    -in "$csr" -out "$crt"

  note "Client created: $crt"
}

revoke_client() {
  local name="$1"
  [[ -n "$name" ]] || { err "Client name required"; exit 1; }
  local crt="$PKI_DIR/certs/${name}.crt"
  [[ -f "$crt" ]] || { err "No certificate for client '$name' at $crt"; exit 1; }

  note "Revoking client '$name'…"
  openssl ca -config "$OPENSSL_CONF" -revoke "$crt" -crl_reason keyCompromise
  openssl ca -gencrl -config "$OPENSSL_CONF" -out "$PKI_DIR/crl/ca.crl"
  note "Revoked. Updated CRL: $PKI_DIR/crl/ca.crl"
}

make_server_conf() {
  local port="${1:-$OVPN_PORT_DEFAULT}"
  local out="$PKI_DIR/output/server.conf"
  note "Writing $out"
  cat > "$out" <<EOF
port ${port}
proto udp
dev tun

ca $PKI_DIR/certs/ca.crt
cert $PKI_DIR/certs/server.crt
key $PKI_DIR/private/server.key
# dh $PKI_DIR/dh.pem   # Only if using RSA/DHE (not needed for EC/ECDHE)
tls-crypt $PKI_DIR/tls-crypt.key

# Security hardening
user nobody
group nogroup
persist-key
persist-tun
keepalive 10 120
verb 3

# Optional tightening:
# tls-version-min 1.2
# ecdh-curve prime256v1
# verify-x509-name ${SERVER_CN} name

# VPN network
server 10.8.0.0 255.255.255.0
topology subnet

# CRL (for revocations)
crl-verify $PKI_DIR/crl/ca.crl
EOF
  note "Server config ready -> $out"
}

make_client_ovpn() {
  local name="$1"; shift
  local remote="$REMOTE_ADDR_DEFAULT"
  local port="$OVPN_PORT_DEFAULT"

  while (( "$#" )); do
    case "$1" in
      --remote) remote="$2"; shift 2;;
      --port)   port="$2"; shift 2;;
      *) err "Unknown option to make-client-ovpn: $1"; exit 1;;
    esac
  done

  [[ -n "$name" ]] || { err "Client name required"; exit 1; }
  [[ -n "$remote" ]] || { err "--remote <IP> required"; exit 1; }

  local ca="$PKI_DIR/certs/ca.crt"
  local crt="$PKI_DIR/certs/${name}.crt"
  local key="$PKI_DIR/private/${name}.key"
  local tck="$PKI_DIR/tls-crypt.key"

  for f in "$ca" "$crt" "$key"; do
    [[ -f "$f" ]] || { err "Missing file: $f"; exit 1; }
  done
  if [[ ! -f "$tck" ]]; then
    err "Missing tls-crypt.key at $tck — create/copy it before generating client profiles."
    exit 1
  fi

  cat <<EOF
client
dev tun
proto udp
remote ${remote} ${port}
nobind
persist-key
persist-tun
verb 3
remote-cert-tls server

<ca>
$(cat "$ca")
</ca>
<cert>
$(cat "$crt")
</cert>
<key>
$(cat "$key")
</key>
<tls-crypt>
$(cat "$tck")
</tls-crypt>
EOF
}

show_paths() {
  cat <<EOF
PKI_DIR:         $PKI_DIR
CA key/cert:     $PKI_DIR/private/ca.key
                 $PKI_DIR/certs/ca.crt
Server key/cert: $PKI_DIR/private/server.key
                 $PKI_DIR/certs/server.crt
CRL:             $PKI_DIR/crl/ca.crl
tls-crypt:       $PKI_DIR/tls-crypt.key
Clients:         $PKI_DIR/private/<name>.key
                 $PKI_DIR/certs/<name>.crt
Server conf:     $PKI_DIR/output/server.conf
EOF
}

parse_global_opts() {
  # Handles options that appear right after the command too
  while (( "$#" )); do
    case "$1" in
      --pki-dir) PKI_DIR="$2"; shift 2;;
      --server-ip) SERVER_IP="$2"; shift 2;;
      --port) OVPN_PORT_DEFAULT="$2"; shift 2;;
      --remote) REMOTE_ADDR_DEFAULT="$2"; shift 2;;
      *) echo "$1"; return 0;; # first non-option (subcommand or arg)
    esac
  done
  echo ""
}

main() {
  require_bins

  local cmd="${1:-help}"
  shift || true

  case "$cmd" in
    help|-h|--help)
      usage
      ;;

    init)
      # Accept flags after 'init'
      while (( "$#" )); do
        case "$1" in
          --server-ip) SERVER_IP="$2"; shift 2;;
          --pki-dir) PKI_DIR="$2"; shift 2;;
          *) err "Unknown option for init: $1"; exit 1;;
        esac
      done
      [[ -n "$SERVER_IP" ]] || { err "init requires --server-ip <IP>"; exit 1; }
      pki_layout
      write_openssl_cnf
      gen_ca
      gen_server
      gen_tlscrypt
      gen_crl
      show_paths
      ;;

    add-client)
      local name="${1:-}"
      shift || true
      [[ -n "$name" ]] || { err "add-client <name>"; exit 1; }
      [[ -d "$PKI_DIR" ]] || { err "PKI not initialized. Run: ./$SCRIPT_NAME init --server-ip <IP>"; exit 1; }
      OPENSSL_CONF="$PKI_DIR/openssl.cnf"
      add_client "$name"
      ;;

    revoke-client)
      local name="${1:-}"
      shift || true
      [[ -n "$name" ]] || { err "revoke-client <name>"; exit 1; }
      [[ -d "$PKI_DIR" ]] || { err "PKI not initialized."; exit 1; }
      OPENSSL_CONF="$PKI_DIR/openssl.cnf"
      revoke_client "$name"
      ;;

    make-server-conf)
      # optional: --port n  and/or --pki-dir handled before calling this
      [[ -d "$PKI_DIR" ]] || { err "PKI not initialized."; exit 1; }
      make_server_conf "$OVPN_PORT_DEFAULT"
      ;;

    make-client-ovpn)
      local name="${1:-}"; shift || true
      [[ -n "$name" ]] || { err "make-client-ovpn <name> --remote <IP>"; exit 1; }
      make_client_ovpn "$name" "$@"
      ;;

    paths)
      show_paths
      ;;

    *)
      err "Unknown command: $cmd"
      usage
      exit 1
      ;;
  esac
}

main "$@"
