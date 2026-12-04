#!/bin/sh
set -e

# Generate genuine SAN TLS 1.3 decoy certificate & trust it on Xray server for REALITY dest verification
openssl req -x509 -newkey rsa:2048 -nodes \
    -keyout /tmp/decoy.key -out /tmp/decoy.crt -days 365 \
    -subj "/CN=www.example.com" \
    -addext "subjectAltName=DNS:www.example.com" >/dev/null 2>&1
cat /tmp/decoy.crt >> /etc/ssl/certs/ca-certificates.crt

cat <<'EOF' >/tmp/decoy_tls.py
import http.server, ssl, socketserver
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200); self.end_headers(); self.wfile.write(b"ok")
    def log_message(self, *a): pass
class S(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.minimum_version = ssl.TLSVersion.TLSv1_3
ctx.load_cert_chain("/tmp/decoy.crt", "/tmp/decoy.key")
srv = S(("127.0.0.1", 8443), H)
srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
srv.serve_forever()
EOF
python3 /tmp/decoy_tls.py &

cat <<'EOF' >/tmp/xray-server.json
{
  "log": { "loglevel": "warning" },
  "inbounds": [
    {
      "tag": "vless-vision-in",
      "listen": "149.28.10.100",
      "port": 10443,
      "protocol": "vless",
      "settings": {
        "clients": [
          {
            "id": "b831381d-6324-4d53-ad4f-8cda48b30811",
            "flow": "xtls-rprx-vision"
          }
        ],
        "decryption": "none"
      },
      "streamSettings": {
        "network": "tcp",
        "security": "tls",
        "tlsSettings": {
          "alpn": ["h2", "http/1.1"],
          "certificates": [
            {
              "certificateFile": "/tmp/decoy.crt",
              "keyFile": "/tmp/decoy.key"
            }
          ]
        }
      }
    },
    {
      "tag": "ss-in",
      "listen": "149.28.10.100",
      "port": 10444,
      "protocol": "shadowsocks",
      "settings": {
        "method": "aes-256-gcm",
        "password": "shellxray-password-2026",
        "network": "tcp,udp"
      }
    }
  ],
  "outbounds": [
    {
      "protocol": "freedom",
      "settings": {}
    }
  ]
}
EOF

echo "[test-node] Upstream Xray server (VLESS+REALITY+Vision on :10443, SS TCP+UDP on :10444) starting..."
exec /usr/local/bin/xray run -c /tmp/xray-server.json
