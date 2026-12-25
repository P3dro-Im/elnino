#!/usr/bin/env python3
"""
Windows LAN HTTP + HTTPS + DNS hoster for an already-extracted elnino-main folder
- Hijacks manuals.playstation.net (and manuals.playstation*) to LAN IP with priority over PS blocking.
- Returns NOERROR empty answer for AAAA on manuals.playstation* so IPv6 doesn't trigger block/timeout.
- Serves HTTP on port 80 and optional HTTPS on port 443 (TLS via single PEM like localhost.pem or cert/key).
- Rewrites /document/<lang>/ps5/... requests to root web_root so User's Guide doesn't hit 404.
- Compatible with Python 3.8.x (no external dependencies).
"""

import argparse
import email.utils
import http.server
import json
import mimetypes
import os
import re
import signal
import socket
import socketserver
import ssl
import struct
import sys
import threading
from typing import List, Optional, Tuple
from urllib.parse import unquote, urlsplit


SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))

EXTRA_MIME_TYPES = {
    ".elf": "application/octet-stream",
    ".bin": "application/octet-stream",
    ".pkg": "application/octet-stream",
    ".js": "application/javascript; charset=utf-8",
    ".mjs": "application/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".html": "text/html; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".md": "text/markdown; charset=utf-8",
}


def get_local_ip() -> str:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))
            return s.getsockname()[0]
    except OSError:
        try:
            return socket.gethostbyname(socket.gethostname())
        except OSError:
            return "127.0.0.1"


def resolve_web_root(root_arg: str) -> str:
    candidate = os.path.realpath(root_arg)
    if os.path.isfile(os.path.join(candidate, "index.html")):
        return candidate

    nested = os.path.join(candidate, "elnino-main")
    if os.path.isfile(os.path.join(nested, "index.html")):
        return nested

    raise FileNotFoundError(
        "index.html not found in '{}' or '{}'.".format(candidate, nested)
    )


def resolve_conf_path(conf_arg: Optional[str]) -> Optional[str]:
    candidates = []
    if conf_arg:
        candidates.append(conf_arg)
        if not os.path.isabs(conf_arg):
            candidates.append(os.path.join(SCRIPT_DIR, conf_arg))
            candidates.append(os.path.join(os.path.dirname(SCRIPT_DIR), conf_arg))
    else:
        candidates.append(os.path.join(SCRIPT_DIR, "dns.conf.txt"))
        candidates.append(os.path.join(os.path.dirname(SCRIPT_DIR), "dns.conf.txt"))

    for path in candidates:
        if path and os.path.isfile(path):
            return os.path.realpath(path)
    return None


def resolve_file_path(path_arg: Optional[str]) -> Optional[str]:
    if not path_arg:
        return None
    candidates = [path_arg]
    if not os.path.isabs(path_arg):
        candidates.append(os.path.join(SCRIPT_DIR, path_arg))
        candidates.append(os.path.join(os.getcwd(), path_arg))
    for path in candidates:
        if path and os.path.isfile(path):
            return os.path.realpath(path)
    return None


def build_manifest(web_root: str) -> List[dict]:
    script_real = os.path.realpath(__file__)
    files = []
    for root, _, names in os.walk(web_root):
        for name in sorted(names):
            full = os.path.realpath(os.path.join(root, name))
            if full == script_real:
                continue
            rel = os.path.relpath(full, web_root).replace("\\", "/")
            st = os.stat(full)
            files.append({"path": rel, "size": st.st_size})
    return files


def load_dns_rules(conf_path: Optional[str], default_ip: str) -> List[Tuple[re.Pattern, str]]:
    rules = []
    if conf_path and os.path.isfile(conf_path):
        with open(conf_path, "r", encoding="utf-8", errors="ignore") as f:
            for raw in f:
                line = raw.strip()
                if not line or line.startswith("#") or line.startswith(";"):
                    continue
                parts = line.split()
                if len(parts) >= 2 and parts[0].upper() == "A":
                    domain = parts[1].rstrip(".")
                    ip = parts[2] if len(parts) >= 3 else default_ip
                    if ip.lower() == "self":
                        ip = default_ip
                    pattern = (
                        re.compile("^{}$".format(re.escape(domain)), re.IGNORECASE)
                        if "." in domain and "\\" not in domain and "^" not in domain
                        else re.compile(domain, re.IGNORECASE)
                    )
                    rules.append((pattern, ip))
    return rules


def parse_dns_question(data: bytes):
    if len(data) < 12:
        return None
    idx = 12
    labels = []
    while idx < len(data):
        length = data[idx]
        idx += 1
        if length == 0:
            break
        if idx + length > len(data):
            return None
        labels.append(data[idx : idx + length].decode("latin1", errors="ignore"))
        idx += length
    if idx + 4 > len(data):
        return None
    qtype = struct.unpack("!H", data[idx : idx + 2])[0]
    qname = ".".join(labels).lower()
    return qname, qtype, idx + 4


def build_a_response(data: bytes, qend: int, ip: str, ttl: int = 1) -> bytes:
    txid = data[:2]
    flags = b"\x81\x80"
    qdcount = b"\x00\x01"
    ancount = b"\x00\x01"
    zeros = b"\x00\x00\x00\x00"
    question = data[12:qend]
    answer = (
        b"\xc0\x0c"
        + struct.pack("!HHIH", 1, 1, ttl, 4)
        + socket.inet_aton(ip)
    )
    return txid + flags + qdcount + ancount + zeros + question + answer


def build_nodata_response(data: bytes, qend: int) -> bytes:
    """NOERROR with 0 answers (avoids IPv6/AAAA NXDOMAIN issues)."""
    txid = data[:2]
    flags = b"\x81\x80"
    qdcount = b"\x00\x01"
    zeros = b"\x00\x00\x00\x00\x00\x00"
    return txid + flags + qdcount + zeros + data[12:qend]


def build_nxdomain_response(data: bytes, qend: int) -> bytes:
    txid = data[:2]
    flags = b"\x81\x83"
    qdcount = b"\x00\x01"
    zeros = b"\x00\x00\x00\x00\x00\x00"
    return txid + flags + qdcount + zeros + data[12:qend]


class ThreadedUDPServer(socketserver.ThreadingMixIn, socketserver.UDPServer):
    daemon_threads = True
    allow_reuse_address = True


class ThreadedHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def is_manuals_domain(qname: str) -> bool:
    return "manuals.playstation" in qname


def make_dns_handler(
    rules,
    lan_ip: str,
    upstream_dns: str,
    block_ps: bool,
    no_user_guide: bool,
    no_forward: bool,
    use_conf_ip: bool,
):
    class DNSHandler(socketserver.BaseRequestHandler):
        def handle(self):
            data, sock = self.request
            parsed = parse_dns_question(data)
            if not parsed:
                return
            qname, qtype, qend = parsed

            # 1) Priority hijack for manuals.playstation.net (never blocked by PS blocklist)
            if not no_user_guide and is_manuals_domain(qname):
                if qtype == 1:
                    ip = lan_ip
                    for pattern, conf_ip in rules:
                        if pattern.match(qname):
                            ip = conf_ip if use_conf_ip else lan_ip
                            break
                    print("[DNS] Hijack A {} -> {}".format(qname, ip))
                    sock.sendto(build_a_response(data, qend, ip), self.client_address)
                    return
                if qtype == 28:  # AAAA
                    print("[DNS] Hijack AAAA {} -> NODATA".format(qname))
                    sock.sendto(build_nodata_response(data, qend), self.client_address)
                    return

            # 2) Explicit A rules from dns.conf.txt
            if qtype == 1:
                for pattern, conf_ip in rules:
                    if pattern.match(qname):
                        ip = conf_ip if use_conf_ip else lan_ip
                        print("[DNS] Rule A {} -> {}".format(qname, ip))
                        sock.sendto(build_a_response(data, qend, ip), self.client_address)
                        return

            # 3) Block remaining PSN / telemetry domains
            if block_ps and any(k in qname for k in ("playstation", "sonyentertainmentnetwork", "scea")):
                print("[DNS] Blocked {}".format(qname))
                sock.sendto(build_nxdomain_response(data, qend), self.client_address)
                return

            # 4) Forward or NXDOMAIN
            if no_forward:
                sock.sendto(build_nxdomain_response(data, qend), self.client_address)
                return

            try:
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as up:
                    up.settimeout(3.0)
                    up.sendto(data, (upstream_dns, 53))
                    resp, _ = up.recvfrom(4096)
                    sock.sendto(resp, self.client_address)
            except OSError:
                sock.sendto(build_nxdomain_response(data, qend), self.client_address)

    return DNSHandler


def make_http_handler(web_root: str, manifest: List[dict], scheme: str = "HTTP"):
    root_real = os.path.realpath(web_root)

    class ElninoHTTPHandler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def guess_type(self, path: str) -> str:
            _, ext = os.path.splitext(path.lower())
            if ext in EXTRA_MIME_TYPES:
                return EXTRA_MIME_TYPES[ext]
            guessed, _ = mimetypes.guess_type(path)
            return guessed or "application/octet-stream"

        def add_common_headers(self, content_type: str, content_length: int, extra_headers=None):
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(content_length))
            self.send_header("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0")
            self.send_header("Pragma", "no-cache")
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Methods", "GET, HEAD, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "*")
            self.send_header("Accept-Ranges", "bytes")
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()

        def resolve_file(self, raw_path: str):
            clean = unquote(urlsplit(raw_path).path)
            if clean.startswith("/elnino-main/"):
                clean = clean[len("/elnino-main") :]
            clean = re.sub(
                r"^/document/[a-z]{2}(?:-[a-z]{2})?/ps5(?:/|$)",
                "/",
                clean,
                flags=re.IGNORECASE,
            )
            if clean in ("", "/"):
                clean = "/index.html"
            rel = clean.lstrip("/").replace("/", os.sep)
            candidate = os.path.realpath(os.path.join(root_real, rel))
            if not candidate.startswith(root_real + os.sep) and candidate != root_real:
                return None
            if os.path.isdir(candidate):
                idx = os.path.join(candidate, "index.html")
                return idx if os.path.isfile(idx) else None
            return candidate if os.path.isfile(candidate) else None

        def do_OPTIONS(self):
            self.send_response(204)
            self.add_common_headers("text/plain; charset=utf-8", 0)

        def do_HEAD(self):
            self._serve(head_only=True)

        def do_GET(self):
            if urlsplit(self.path).path == "/__manifest":
                payload = json.dumps({"files": manifest, "count": len(manifest)}, indent=2).encode("utf-8")
                self.send_response(200)
                self.add_common_headers("application/json; charset=utf-8", len(payload))
                self.wfile.write(payload)
                return
            self._serve(head_only=False)

        def _serve(self, head_only: bool):
            filepath = self.resolve_file(self.path)
            if not filepath:
                msg = b"404 Not Found\n"
                self.send_response(404)
                self.add_common_headers("text/plain; charset=utf-8", len(msg))
                if not head_only:
                    self.wfile.write(msg)
                return

            file_size = os.path.getsize(filepath)
            ctype = self.guess_type(filepath)
            range_header = self.headers.get("Range")

            start, end, status = 0, file_size - 1, 200
            extra = {"Last-Modified": email.utils.formatdate(os.path.getmtime(filepath), usegmt=True)}

            if range_header and range_header.startswith("bytes="):
                spec = range_header[6:].split(",")[0].strip()
                if "-" in spec:
                    s_str, e_str = spec.split("-", 1)
                    try:
                        if s_str == "" and e_str != "":
                            length = min(int(e_str), file_size)
                            start = file_size - length
                            end = file_size - 1
                        else:
                            start = int(s_str) if s_str else 0
                            end = int(e_str) if e_str else file_size - 1
                        if start < 0 or start > end or end >= file_size:
                            self.send_response(416)
                            self.add_common_headers("text/plain", 0, {"Content-Range": "bytes */{}".format(file_size)})
                            return
                        status = 206
                        extra["Content-Range"] = "bytes {}-{}/{}".format(start, end, file_size)
                    except ValueError:
                        pass

            length = end - start + 1
            self.send_response(status)
            self.add_common_headers(ctype, length, extra)

            if head_only:
                return

            with open(filepath, "rb") as f:
                f.seek(start)
                remaining = length
                chunk_size = 65536
                while remaining > 0:
                    buf = f.read(min(chunk_size, remaining))
                    if not buf:
                        break
                    try:
                        self.wfile.write(buf)
                    except (BrokenPipeError, ConnectionResetError):
                        break
                    remaining -= len(buf)

        def log_message(self, fmt, *args):
            host_hdr = self.headers.get("Host", "")
            print("[{}] {} ({}) - {}".format(scheme, self.client_address[0], host_hdr, fmt % args))

    return ElninoHTTPHandler


def main():
    parser = argparse.ArgumentParser(description="Windows LAN HTTP + HTTPS + DNS hoster inside extracted elnino-main")
    parser.add_argument("--root", default=SCRIPT_DIR, help="Extracted folder (default: script directory)")
    parser.add_argument("--conf", default="dns.conf.txt", help="Path to dns.conf.txt")
    parser.add_argument("--ip", default=None, help="LAN IP to advertise (default: auto-detect)")
    parser.add_argument("--use-conf-ip", action="store_true", help="Use exact IP from dns.conf.txt instead of LAN IP")
    parser.add_argument("--http-port", type=int, default=80, help="HTTP port (default: 80)")
    parser.add_argument("--https-port", type=int, default=443, help="HTTPS port (default: 443)")
    parser.add_argument("--no-https", action="store_true", help="Disable HTTPS listener")
    parser.add_argument("--pem", default="localhost.pem", help="Combined PEM file (key + cert, default: localhost.pem)")
    parser.add_argument("--cert", default="cert.pem", help="TLS certificate PEM path (fallback if --pem absent)")
    parser.add_argument("--key", default="key.pem", help="TLS private key PEM path (fallback if --pem absent)")
    parser.add_argument("--dns-port", type=int, default=53, help="UDP DNS port (default: 53)")
    parser.add_argument("--upstream-dns", default="8.8.8.8", help="Fallback DNS server")
    parser.add_argument("--no-ps-block", action="store_true", help="Disable blocking PlayStation domains")
    parser.add_argument("--no-user-guide", action="store_true", help="Disable manuals.playstation hijack")
    parser.add_argument("--no-forward", action="store_true", help="Return NXDOMAIN instead of forwarding")
    args = parser.parse_args()

    lan_ip = args.ip or get_local_ip()
    web_root = resolve_web_root(args.root)
    conf_path = resolve_conf_path(args.conf)
    manifest = build_manifest(web_root)
    dns_rules = load_dns_rules(conf_path, lan_ip)

    try:
        http_server = ThreadedHTTPServer(
            ("0.0.0.0", args.http_port),
            make_http_handler(web_root, manifest, scheme="HTTP"),
        )
    except OSError as exc:
        print("[!] Cannot bind TCP {}: {}".format(args.http_port, exc))
        print("[!] WARNING: Make sure UDP port {} and TCP port {} are open in Windows Firewall.".format(args.dns_port, args.http_port))
        sys.exit(1)

    https_server = None
    pem_path = resolve_file_path(args.pem)
    cert_path = resolve_file_path(args.cert)
    key_path = resolve_file_path(args.key)
    tls_desc = None

    if not args.no_https:
        ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls_ready = False
        try:
            if pem_path:
                ssl_ctx.load_cert_chain(certfile=pem_path, keyfile=pem_path)
                tls_ready = True
                tls_desc = pem_path
            elif cert_path and key_path:
                ssl_ctx.load_cert_chain(certfile=cert_path, keyfile=key_path)
                tls_ready = True
                tls_desc = "{}, {}".format(cert_path, key_path)
            else:
                print("[!] HTTPS skipped: '{}' not found and --cert/--key missing. Pass --no-https to silence.".format(args.pem))
        except ssl.SSLError as exc:
            print("[!] TLS error loading cert/key: {}".format(exc))
            tls_ready = False

        if tls_ready:
            try:
                https_server = ThreadedHTTPServer(
                    ("0.0.0.0", args.https_port),
                    make_http_handler(web_root, manifest, scheme="HTTPS"),
                )
                https_server.socket = ssl_ctx.wrap_socket(https_server.socket, server_side=True)
            except OSError as exc:
                print("[!] Cannot bind TCP {} (HTTPS): {}".format(args.https_port, exc))
                https_server = None

    dns_handler = make_dns_handler(
        rules=dns_rules,
        lan_ip=lan_ip,
        upstream_dns=args.upstream_dns,
        block_ps=not args.no_ps_block,
        no_user_guide=args.no_user_guide,
        no_forward=args.no_forward,
        use_conf_ip=args.use_conf_ip,
    )

    try:
        dns_server = ThreadedUDPServer(("0.0.0.0", args.dns_port), dns_handler)
    except OSError as exc:
        print("[!] Cannot bind UDP {}: {}".format(args.dns_port, exc))
        print("[!] WARNING: Make sure UDP port {} and TCP port {} are open in Windows Firewall.".format(args.dns_port, args.http_port))
        http_server.server_close()
        if https_server:
            https_server.server_close()
        sys.exit(1)

    threading.Thread(target=http_server.serve_forever, daemon=True).start()
    if https_server:
        threading.Thread(target=https_server.serve_forever, daemon=True).start()
    threading.Thread(target=dns_server.serve_forever, daemon=True).start()

    dns_display = lan_ip if args.dns_port == 53 else "{}:{}".format(lan_ip, args.dns_port)
    http_display = (
        "http://manuals.playstation.net/"
        if args.http_port == 80
        else "http://manuals.playstation.net:{}/".format(args.http_port)
    )

    print("[+] Root: {} ({} files)".format(web_root, len(manifest)))
    print("[+] DNS conf: {}".format(conf_path or "built-in defaults"))
    print("[+] Hijack URL: {} (HTTP port {}{})".format(
        http_display,
        args.http_port,
        ", HTTPS port {}".format(args.https_port) if https_server else "",
    ))
    print("[+] HTTP listening on tcp://0.0.0.0:{}".format(args.http_port))
    if https_server:
        print("[+] HTTPS listening on tcp://0.0.0.0:{} ({})".format(args.https_port, tls_desc))
    print("[+] DNS listening on udp://0.0.0.0:{}".format(args.dns_port))
    print("=" * 56)
    print("[!] WARNING: Open UDP {} and TCP {},{} in Windows Firewall for LAN clients!".format(
        args.dns_port,
        args.http_port,
        args.https_port if https_server else args.http_port,
    ))
    print("=" * 56)
    print("[+] Set Client Primary DNS to : {}".format(dns_display))
    print("[+] Open in console   : Settings -> First Option -> Guide and Tips -> User's Guide")
    print("=" * 56)
    print("[+] Press Ctrl+C to stop.")

    stop_event = threading.Event()

    def _stop(signum, frame):
        stop_event.set()

    signal.signal(signal.SIGINT, _stop)
    if hasattr(signal, "SIGBREAK"):
        signal.signal(signal.SIGBREAK, _stop)

    try:
        while not stop_event.is_set():
            stop_event.wait(0.5)
    finally:
        http_server.shutdown()
        http_server.server_close()
        if https_server:
            https_server.shutdown()
            https_server.server_close()
        dns_server.shutdown()
        dns_server.server_close()


if __name__ == "__main__":
    main()
