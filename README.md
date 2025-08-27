# OpenVPN PKI Helper

This repo provides a Bash script (`ovpn-pki.sh`) that automates setting up a small certificate authority (CA), issuing server and client certificates, and generating OpenVPN configuration files.

The defaults are modern and safe:
- EC (P-256) keys
- SHA-256 signatures
- Leaf cert validity: **825 days**
- CA validity: **10 years**
- Includes `tls-crypt.key` for control channel protection
- Server CN set to **vpn-node-1**, with **IP SAN** instead of FQDN

---

## Quick Start

Since the server name is `vpn-node-1` and clients connect by **IP**, here’s how to get running:

```bash
# 1) Initialize PKI and issue server cert with IP SAN
./ovpn-pki.sh init --server-ip 203.0.113.10

# 2) Add a client
./ovpn-pki.sh add-client student1

# 3) Create server.conf to deploy on the server
./ovpn-pki.sh make-server-conf

# Copy these files to the server (keep permissions tight):
#   ./openvpn-pki/certs/ca.crt
#   ./openvpn-pki/certs/server.crt
#   ./openvpn-pki/private/server.key
#   ./openvpn-pki/tls-crypt.key
#   ./openvpn-pki/crl/ca.crl
#   ./openvpn-pki/output/server.conf

# 4) Emit an inline client profile (connect by IP, port 1194)
./ovpn-pki.sh make-client-ovpn student1 --remote 203.0.113.10 --port 1194 > student1.ovpn
