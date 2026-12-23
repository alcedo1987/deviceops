#!/usr/bin/env bash
set -euo pipefail

if [[ $# -lt 1 || $# -gt 2 ]]; then
  echo "usage: $0 <lan-ip> [output-dir]" >&2
  exit 2
fi

lan_ip="$1"
output_dir="${2:-.deviceops-dev-tls}"
mkdir -p "$output_dir"
chmod 700 "$output_dir"

ca_key="$output_dir/deviceops-dev-ca.key"
ca_cert="$output_dir/deviceops-dev-ca.crt"
server_key="$output_dir/deviceops-dev-server.key"
server_csr="$output_dir/deviceops-dev-server.csr"
server_cert="$output_dir/deviceops-dev-server.crt"
serial_file="$output_dir/deviceops-dev-ca.srl"
openssl_cfg="$(mktemp)"
trap 'rm -f "$openssl_cfg" "$server_csr" "$serial_file"' EXIT

if [[ -e "$ca_key" || -e "$ca_cert" || -e "$server_key" || -e "$server_cert" ]]; then
  echo "refusing to overwrite existing certificate material in $output_dir" >&2
  exit 3
fi

cat >"$openssl_cfg" <<EOF
[req]
distinguished_name = dn
prompt = no
req_extensions = req_ext

[dn]
CN = DeviceOps bootstrap dev server

[req_ext]
subjectAltName = @alt_names

[alt_names]
IP.1 = $lan_ip
DNS.1 = deviceops.local

[server_ext]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature,keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = @alt_names
EOF

openssl req -x509 -newkey rsa:3072 -sha256 -nodes \
  -keyout "$ca_key" -out "$ca_cert" -days 825 \
  -subj "/CN=DeviceOps local test CA"
openssl req -new -newkey rsa:3072 -sha256 -nodes \
  -keyout "$server_key" -out "$server_csr" -config "$openssl_cfg"
openssl x509 -req -sha256 -in "$server_csr" \
  -CA "$ca_cert" -CAkey "$ca_key" -CAcreateserial \
  -out "$server_cert" -days 397 -extfile "$openssl_cfg" -extensions server_ext

chmod 600 "$ca_key" "$server_key"
chmod 644 "$ca_cert" "$server_cert"

echo "created test-only certificate material:"
echo "  Windows trust anchor: $ca_cert"
echo "  server certificate:   $server_cert"
echo "  server private key:   $server_key"
echo "  SAN IP:               $lan_ip"
echo "Do not commit or reuse these files in production."
