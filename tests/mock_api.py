#!/usr/bin/env python3
"""Mock Windscribe API for offline tests of windscribe-ctl."""
import base64, json
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse, parse_qs

LOCATIONS = {"data": [{
    "id": 65, "name": "US Central", "country_code": "US", "premium_only": 0,
    "groups": [{"id": 86, "city": "Dallas", "nick": "Ranch", "pro": 1,
                "wg_pubkey": "pASG4FD9LwOfJukT/wYbUF10gD6v8DVuv5hrNbiOnHQ=",
                "wg_endpoint": "127.0.0.1", "ovpn_x509": "dfw-86.windscribe.com",
                "health": 7,
                "nodes": [{"ip": "198.44.137.35", "ip2": "198.44.137.36",
                           "ip3": "198.44.137.37",
                           "hostname": "us-central-112.whiskergalaxy.com",
                           "health": 3}]}]}]}

class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass
    def reply(self, obj):
        body = obj if isinstance(obj, bytes) else json.dumps(obj).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def do_GET(self):
        p = urlparse(self.path).path
        if p.startswith("/serverlist/"):
            return self.reply(LOCATIONS)
        if p == "/PortMap":
            return self.reply({"data": {"portmap": [
                {"heading": "WireGuard", "use": "ip", "ports": ["443", "53"]},
                {"heading": "OpenVPN UDP", "use": "ip2", "ports": ["443", "1194"]},
                {"heading": "OpenVPN TCP", "use": "ip2", "ports": ["443"]},
                {"heading": "Stealth", "use": "ip3", "ports": ["443"]},
                {"heading": "WStunnel", "use": "ip3", "ports": ["443"]}]}})
        if p == "/ServerCredentials":
            return self.reply({"data": {
                "username": base64.b64encode(b"wsuser").decode(),
                "password": base64.b64encode(b"wspass").decode()}})
        if p == "/ServerConfigs":
            return self.reply(b"client\ndev tun\nresolv-retry infinite\n<ca>\nMOCKCA\n</ca>\n")
        self.reply({"errorCode": 404, "errorMessage": p})
    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        form = parse_qs(self.rfile.read(length).decode())
        p = urlparse(self.path).path
        if p == "/Session":
            if form.get("password", [""])[0] != "secret":
                return self.reply({"errorCode": 702, "errorMessage": "bad creds"})
            return self.reply({"data": {"session_auth_hash": "TESTHASH",
                "username": form["username"][0], "is_premium": 1,
                "loc_hash": "abc123", "traffic_max": 0, "traffic_used": 0}})
        if p == "/WgConfigs/init":
            assert self.headers.get("Authorization") == "Bearer TESTHASH"
            assert form["wg_pubkey"][0]
            return self.reply({"data": {"config": {
                "PresharedKey": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                "AllowedIPs": "0.0.0.0/0", "HashedCIDR": ["100.64.0.0/10"]}}})
        self.reply({"errorCode": 404, "errorMessage": p})

if __name__ == "__main__":
    HTTPServer(("127.0.0.1", 18099), H).serve_forever()
