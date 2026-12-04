#!/bin/sh
set -e

# Generate TLS 1.3 cert for www.example.com so REALITY dest handshake on :443 succeeds 100% offline
openssl req -x509 -newkey rsa:2048 -nodes \
    -keyout /tmp/key.pem -out /tmp/cert.pem -days 365 \
    -subj "/CN=www.example.com" >/dev/null 2>&1

cat <<'EOF' >/tmp/target_server.py
import http.server, socketserver, socket, ssl, threading, json, base64

VLESS_REALITY_URI = (
    "vless://b831381d-6324-4d53-ad4f-8cda48b30811@149.28.20.100:10443"
    "?encryption=none&flow=xtls-rprx-vision&security=tls"
    "&sni=www.example.com&fp=chrome&type=tcp#Docker-VLESS-Vision"
)
SS_URI = "ss://YWVzLTI1Ni1nY206c2hlbGx4cmF5LXBhc3N3b3JkLTIwMjY=@149.28.20.100:10444#Docker-SS-UDP"

class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path.startswith("/generate_204"):
            self.send_response(204)
            self.end_headers()
        elif self.path.startswith("/sub"):
            body = base64.b64encode(f"{VLESS_REALITY_URI}\n{SS_URI}".encode()).decode().encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            peer_ip = self.client_address[0]
            via = "PROXIED_VIA_XRAY_NODE" if peer_ip == "149.28.20.100" else "DIRECT_FROM_ROUTER_WAN"
            payload = json.dumps({"client_seen_ip": peer_ip, "mode": via}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
    def log_message(self, format, *args):
        pass

class ThreadedHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True

def run_tls_dest():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain("/tmp/cert.pem", "/tmp/key.pem")
    srv = ThreadedHTTPServer(("0.0.0.0", 443), Handler)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    srv.serve_forever()

def udp_echo():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", 8080))
    while True:
        data, addr = s.recvfrom(2048)
        via = "UDP_PROXIED_VIA_XRAY" if addr[0] == "149.28.20.100" else f"UDP_DIRECT:{addr[0]}"
        s.sendto(f"{via}:{data.decode('utf-8','ignore')}".encode(), addr)

threading.Thread(target=run_tls_dest, daemon=True).start()
threading.Thread(target=udp_echo, daemon=True).start()
print("[test-target] Target website listening on 149.28.20.200 (:8080 HTTP/UDP, :443 TLS 1.3)")
ThreadedHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
EOF

exec python3 /tmp/target_server.py
