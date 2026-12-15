"""A small HTTP forward proxy demonstrating application-layer filtering."""
from __future__ import annotations

import argparse
import http.client
import json
import select
import socket
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

from firewall import Firewall
from logger import RequestLogger


class ProxyHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    firewall: Firewall
    request_logger: RequestLogger

    def do_GET(self) -> None:
        self._forward()

    def do_HEAD(self) -> None:
        self._forward()

    def do_POST(self) -> None:
        self._forward()

    def do_PUT(self) -> None:
        self._forward()

    def do_DELETE(self) -> None:
        self._forward()

    def do_OPTIONS(self) -> None:
        self._forward()

    def do_TRACE(self) -> None:
        self._forward()

    def do_CONNECT(self) -> None:
        # CONNECT carries only host:port; the HTTPS request path/content stays
        # encrypted. Restrict tunnels to the standard HTTPS port.
        target = urlsplit("//" + self.path)
        host = target.hostname
        try:
            port = target.port
        except ValueError:
            self.send_error(400, "Invalid CONNECT destination")
            return
        if not host or port != 443:
            self.send_error(403, "Only HTTPS tunnels on port 443 are allowed")
            return

        allowed, reason = self.firewall.check(host, "/", "CONNECT")
        if not allowed:
            self.request_logger.record("BLOCKED", "CONNECT", host, "/", reason)
            self.send_error(403, f"Blocked by Application Firewall: {reason}")
            return

        upstream = None
        try:
            upstream = socket.create_connection((host, port), timeout=10)
            self.send_response(200, "Connection Established")
            self.end_headers()
            self.wfile.flush()
            self.close_connection = True
            self.request_logger.record("TUNNELED", "CONNECT", host, "/", "host allowed; HTTPS contents are encrypted")
            self.connection.settimeout(60)
            upstream.settimeout(60)
            peers = (self.connection, upstream)
            while True:
                readable, _, exceptional = select.select(peers, [], peers)
                if exceptional:
                    break
                for source in readable:
                    data = source.recv(65536)
                    if not data:
                        return
                    destination = upstream if source is self.connection else self.connection
                    destination.sendall(data)
        except (OSError, socket.timeout):
            # The tunnel may be closed normally when either peer disconnects.
            return
        finally:
            if upstream:
                upstream.close()

    def _forward(self) -> None:
        target = urlsplit(self.path)
        if target.scheme.lower() != "http" or not target.hostname:
            self.send_error(400, "Use an absolute http:// URL with this proxy")
            return

        host = target.hostname
        port = target.port or 80
        path = target.path or "/"
        if target.query:
            path += "?" + target.query
        allowed, reason = self.firewall.check(host, path, self.command)
        if not allowed:
            self.request_logger.record("BLOCKED", self.command, host, path, reason)
            body = f"Blocked by Application Firewall: {reason}\n".encode()
            self.send_response(403, "Forbidden")
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_connection_close()
            self.end_headers()
            self.wfile.write(body)
            return

        connection = http.client.HTTPConnection(host, port, timeout=10)
        headers = {k: v for k, v in self.headers.items()
                   if k.lower() not in {"proxy-connection", "connection", "host"}}
        headers["Host"] = host if port == 80 else f"{host}:{port}"
        body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        try:
            connection.request(self.command, path, body=body or None, headers=headers)
            response = connection.getresponse()
            payload = response.read()
            self.send_response(response.status, response.reason)
            for key, value in response.getheaders():
                if key.lower() not in {"connection", "transfer-encoding", "keep-alive"}:
                    self.send_header(key, value)
            self.send_header("Content-Length", str(len(payload)))
            self.send_connection_close()
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(payload)
            self.request_logger.record("ALLOWED", self.command, host, path, "matched no blocking rule")
        except (OSError, http.client.HTTPException, socket.timeout) as exc:
            self.request_logger.record("ERROR", self.command, host, path, str(exc))
            if not self.wfile.closed:
                self.send_error(502, f"Could not reach destination: {exc}")
        finally:
            connection.close()

    def send_connection_close(self) -> None:
        self.send_header("Connection", "close")
        self.close_connection = True

    def log_message(self, fmt: str, *args: object) -> None:
        # Request details are written in the structured firewall log instead.
        return


def main() -> None:
    parser = argparse.ArgumentParser(description="Educational application-level HTTP firewall proxy")
    parser.add_argument("--host", default="127.0.0.1", help="interface to listen on (default: localhost only)")
    parser.add_argument("--port", type=int, default=8080, help="proxy port (default: 8080)")
    parser.add_argument("--config", default="config.json", help="path to firewall rules JSON")
    args = parser.parse_args()

    with open(args.config, encoding="utf-8") as config_file:
        rules = json.load(config_file)
    handler = type("ConfiguredProxyHandler", (ProxyHandler,), {
        "firewall": Firewall(rules),
        "request_logger": RequestLogger("logs/firewall.log"),
    })
    server = ThreadingHTTPServer((args.host, args.port), handler)
    print(f"Application Firewall listening at http://{args.host}:{args.port}")
    print("Press Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping firewall...")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
