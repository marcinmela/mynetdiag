#!/usr/bin/env python3
"""Servers for the Lagtrail fault lab (lab/README.md, ADR 012). Standard library only.

  inet    the internet's services (in mnd-inet):
            on the web addresses: UDP and TCP echo on port 7, HTTP on port 80 (/small, /big,
            POST /upload), TCP 443 (accepts and closes; with --cert/--key HTTPS instead, with
            the same paths and DNS over HTTPS on /dns-query), and DNS (UDP and TCP on port 53,
            with --cert/--key also DNS over TLS on 853): a public resolver;
            on the resolver addresses: DNS (UDP and TCP on port 53) and TCP 443 (accepts and
            closes): the computer's resolver
  dns     a DNS server with the lab zone (UDP and TCP), for the DNS scenarios: the
            dns-intercept resolver on the router, and resolvers that are slow, rewrite NXDOMAIN
            or do not validate DNSSEC
  portal  the captive portal's HTTP server (captive-portal scenario)
  igd     a home router's UPnP Internet Gateway Device (SSDP, its description and SOAP control),
            NAT-PMP and PCP, reporting --wan as its WAN address (router-igd scenario; S21)
  https   an HTTPS server with any certificate, answering every path (tls-intercept scenario)

Every server binds its sockets, then creates the file given with --ready, then serves until it
is killed. Every client connection has a timeout, so a stuck client cannot pin a thread.
"""

import argparse
import base64
import http.server
import socket
import socketserver
import ssl
import struct
import sys
import threading
import time
import urllib.parse

WEB4 = "192.0.2.10"
WEB6 = "2001:db8:f::10"
RESOLVER4 = "192.0.2.53"
RESOLVER6 = "2001:db8:f::53"
PORTAL4 = "192.168.50.1"

PORTAL_HOST = "portal.lab.example"
PORTAL_URL = f"http://{PORTAL_HOST}/login"

SMALL_BODY = b"lagtrail lab web server\n"
BIG_BODY_LEN = 256 * 1024
MAX_UPLOAD = 16 * 1024 * 1024
CLIENT_TIMEOUT_S = 10


def family(address):
    return socket.AF_INET6 if ":" in address else socket.AF_INET


# --- UDP echo ------------------------------------------------------------------------------


def udp_echo(address, port):
    sock = socket.socket(family(address), socket.SOCK_DGRAM)
    sock.bind((address, port))

    def serve():
        while True:
            data, peer = sock.recvfrom(65535)
            sock.sendto(data, peer)

    return serve


# --- TCP -----------------------------------------------------------------------------------


class EchoHandler(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(CLIENT_TIMEOUT_S)
        try:
            while data := self.request.recv(65535):
                self.request.sendall(data)
        except OSError:
            pass


class CloseHandler(socketserver.BaseRequestHandler):
    def handle(self):
        pass


def tcp_server(address, port, handler):
    class Server(socketserver.ThreadingTCPServer):
        address_family = family(address)
        allow_reuse_address = True
        daemon_threads = True

    return Server((address, port), handler).serve_forever


# --- HTTP ----------------------------------------------------------------------------------


class QuietHandler(http.server.BaseHTTPRequestHandler):
    timeout = CLIENT_TIMEOUT_S
    protocol_version = "HTTP/1.1"

    def log_message(self, format, *args):
        sys.stderr.write("%s %s\n" % (self.address_string(), format % args))

    def reply(self, status, body, headers=()):
        self.send_response(status)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)


class WebHandler(QuietHandler):
    def do_GET(self):
        if self.path == "/generate_204":
            # The connectivity check of Android and Chrome OS (G4): 204 and no body.
            self.send_response(204)
            self.send_header("Content-Length", "0")
            self.send_header("Connection", "close")
            self.end_headers()
        elif self.path == "/small":
            self.reply(200, SMALL_BODY)
        elif self.path == "/big":
            self.reply(200, b"x" * BIG_BODY_LEN)
        else:
            self.reply(404, b"not found\n")

    def do_POST(self):
        if self.path != "/upload":
            self.reply(404, b"not found\n")
            return
        length = int(self.headers.get("Content-Length", "0"))
        if not 0 <= length <= MAX_UPLOAD:
            self.reply(413, b"too large\n")
            return
        remaining = length
        while remaining:
            chunk = self.rfile.read(min(remaining, 65536))
            if not chunk:
                return
            remaining -= len(chunk)
        self.reply(200, f"{length}\n".encode())


class PortalHandler(QuietHandler):
    """Answers every request for another site with a redirect to the login page."""

    def do_GET(self):
        host = self.headers.get("Host", "").split(":")[0].lower()
        if host == PORTAL_HOST:
            self.reply(200, b"captive portal: log in to continue\n")
        else:
            self.reply(302, b"", [("Location", PORTAL_URL)])

    do_HEAD = do_GET
    do_POST = do_GET


def http_server(address, port, handler):
    class Server(http.server.ThreadingHTTPServer):
        address_family = family(address)
        allow_reuse_address = True
        daemon_threads = True

        def server_bind(self):
            # HTTPServer.server_bind looks up the address's name; the lab has no DNS for it.
            socketserver.TCPServer.server_bind(self)
            self.server_name = address
            self.server_port = port

    return Server((address, port), handler).serve_forever


# --- DNS -----------------------------------------------------------------------------------
# A small authoritative-and-recursive stand-in: it answers the lab zone itself. It models what
# the extended DNS tests (S21, ADR 026) look at: TCP, EDNS buffer sizes and truncation, a
# validating resolver's AD bit and SERVFAIL, NXDOMAIN rewriting, and slow or uncached answers.

TYPE_A = 1
TYPE_TXT = 16
CLASS_CH = 3
RCODE_REFUSED = 5
TYPE_AAAA = 28
TYPE_OPT = 41
CLASS_IN = 1
RCODE_SERVFAIL = 2
RCODE_NXDOMAIN = 3
FLAG_TC = 0x0200
FLAG_AD = 0x0020
EDNS_DO = 0x8000
SERVER_UDP_SIZE = 4096

SIGNED_NAME = "signed.lab.example"
BOGUS_NAME = "bogus.lab.example"
BIG_NAME = "big.lab.example"
# Like Cloudflare's whoami.cloudflare (TXT, class CH): the asker's address. Only the internet's
# own servers answer it; a scenario resolver refuses it, as a router's forwarder does.
WHOAMI_NAME = "whoami.lab.example"
BOGUS4 = "192.0.2.66"
# 12 TXT records of 250 bytes: an answer of about 3.2 kB, fragmented over a 1500-byte link.
BIG_TXT = [bytes([97 + i]) * 250 for i in range(12)]


class Resolver:
    """What a DNS server answers, and how."""

    def __init__(
        self,
        identity,
        validating=True,
        hijack=None,
        delay_ms=0,
        uncached_delay_ms=0,
        whoami=False,
    ):
        self.records = {
            "www.lab.example": {TYPE_A: [WEB4], TYPE_AAAA: [WEB6]},
            "resolver.lab.example": {TYPE_A: [identity]},
            PORTAL_HOST: {TYPE_A: [PORTAL4]},
            SIGNED_NAME: {TYPE_A: [WEB4]},
            BOGUS_NAME: {TYPE_A: [BOGUS4]},
            BIG_NAME: {},
        }
        self.validating = validating
        self.whoami = whoami
        self.hijack = hijack
        self.delay_s = delay_ms / 1000
        self.uncached_delay_s = uncached_delay_ms / 1000
        self.seen = set()
        self.lock = threading.Lock()

    def delay(self, name):
        """Seconds to wait before answering `name` (asked for the first time: uncached)."""
        with self.lock:
            first = name not in self.seen
            self.seen.add(name)
        return self.delay_s + (self.uncached_delay_s if first else 0)

    def answer(self, packet, udp, peer=None):
        """The answer to `packet` from `peer` (an address), or None if it is not a query. Over
        UDP, an answer larger than the client's buffer (512 bytes without EDNS) is truncated (TC,
        no records)."""
        parsed = parse_question(packet)
        if parsed is None:
            return None, 0
        qid, flags, name, qtype, qclass, end = parsed
        edns = parse_edns(packet, end)
        answers = []
        rcode = 0
        authentic = False
        if qclass == CLASS_CH:
            if self.whoami and name == WHOAMI_NAME and qtype == TYPE_TXT and peer:
                text = peer.encode()
                answers.append(rr(TYPE_TXT, bytes([len(text)]) + text, CLASS_CH))
            else:
                rcode = RCODE_REFUSED
        elif name == BOGUS_NAME and self.validating:
            rcode = RCODE_SERVFAIL
        elif name not in self.records:
            if self.hijack and qclass == CLASS_IN and qtype == TYPE_A:
                answers.append(rr_address(TYPE_A, self.hijack))
            elif not self.hijack:
                rcode = RCODE_NXDOMAIN
        elif qclass == CLASS_IN:
            if name == BIG_NAME and qtype == TYPE_TXT:
                answers = [rr(TYPE_TXT, bytes([len(t)]) + t) for t in BIG_TXT]
            for value in self.records[name].get(qtype, []):
                answers.append(rr_address(qtype, value))
            asked_dnssec = (edns is not None and edns[1] & EDNS_DO) or flags & FLAG_AD
            authentic = self.validating and name == SIGNED_NAME and bool(asked_dnssec)
        # QR, AA and RA set; opcode and RD copied from the query.
        out_flags = 0x8000 | (flags & 0x7900) | 0x0400 | 0x0080 | rcode
        if authentic:
            out_flags |= FLAG_AD
        opt = b""
        if edns is not None:
            opt = b"\x00" + struct.pack("!HHIH", TYPE_OPT, SERVER_UDP_SIZE, edns[1] & EDNS_DO, 0)
        question = packet[12:end]
        body = b"".join(answers)
        limit = (max(512, edns[0]) if edns is not None else 512) if udp else 65535
        if 12 + len(question) + len(body) + len(opt) > limit:
            out_flags |= FLAG_TC
            answers, body = [], b""
        header = struct.pack("!HHHHHH", qid, out_flags, 1, len(answers), 0, 1 if opt else 0)
        return header + question + body + opt, self.delay(name)


def rr(rtype, rdata, rclass=CLASS_IN):
    ttl = 0 if rclass == CLASS_CH else 60
    return struct.pack("!HHHIH", 0xC00C, rtype, rclass, ttl, len(rdata)) + rdata


def rr_address(rtype, value):
    return rr(rtype, socket.inet_pton(family(value), value))


def parse_question(packet):
    """Returns (id, flags, name, qtype, qclass, end of question) or None."""
    if len(packet) < 12:
        return None
    qid, flags, qdcount = struct.unpack("!HHH", packet[:6])
    if flags & 0x8000 or qdcount != 1:
        return None
    labels, pos = [], 12
    while True:
        if pos >= len(packet):
            return None
        length = packet[pos]
        pos += 1
        if length == 0:
            break
        if length > 63 or pos + length > len(packet):
            return None
        labels.append(packet[pos : pos + length].decode("ascii", "replace").lower())
        pos += length
    if pos + 4 > len(packet):
        return None
    qtype, qclass = struct.unpack("!HH", packet[pos : pos + 4])
    return qid, flags, ".".join(labels), qtype, qclass, pos + 4


def parse_edns(packet, end):
    """(UDP size, EDNS flags) of the query's OPT record (the only additional record a client
    sends), or None."""
    arcount = struct.unpack("!H", packet[10:12])[0]
    if arcount < 1 or end + 11 > len(packet) or packet[end] != 0:
        return None
    rtype, size, ttl = struct.unpack("!HHI", packet[end + 1 : end + 9])
    if rtype != TYPE_OPT:
        return None
    return size, ttl & 0xFFFF


def dns_udp_server(address, resolver, port=53):
    sock = socket.socket(family(address), socket.SOCK_DGRAM)
    sock.bind((address, port))

    def reply(answer, peer, wait):
        time.sleep(wait)
        sock.sendto(answer, peer)

    def serve():
        while True:
            packet, peer = sock.recvfrom(4096)
            answer, wait = resolver.answer(packet, udp=True, peer=peer[0])
            if answer is None:
                continue
            if wait:
                threading.Thread(target=reply, args=(answer, peer, wait), daemon=True).start()
            else:
                sock.sendto(answer, peer)

    return serve


def read_exact(sock, n):
    data = b""
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            return None
        data += chunk
    return data


def stream_handler(resolver, tls=None):
    """DNS over TCP (RFC 7766), or over TLS (RFC 7858) with `tls`: length-prefixed messages,
    several per connection."""

    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            conn = self.request
            conn.settimeout(CLIENT_TIMEOUT_S)
            try:
                if tls is not None:
                    conn = tls.wrap_socket(conn, server_side=True)
                while (length := read_exact(conn, 2)) is not None:
                    packet = read_exact(conn, struct.unpack("!H", length)[0])
                    if packet is None:
                        return
                    answer, wait = resolver.answer(packet, udp=False, peer=self.client_address[0])
                    if answer is None:
                        return
                    time.sleep(wait)
                    conn.sendall(struct.pack("!H", len(answer)) + answer)
            except (OSError, ssl.SSLError):
                pass

    return Handler


def doh_handler(resolver):
    """DNS over HTTPS (RFC 8484): POST or GET ?dns= on /dns-query."""

    class Handler(QuietHandler):
        def query(self, packet):
            answer, wait = resolver.answer(packet, udp=False, peer=self.client_address[0])
            if answer is None:
                self.reply(400, b"not a DNS query\n")
                return
            time.sleep(wait)
            self.send_response(200)
            self.send_header("Content-Type", "application/dns-message")
            self.send_header("Content-Length", str(len(answer)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(answer)

        def do_POST(self):
            if self.path != "/dns-query":
                self.reply(404, b"not found\n")
                return
            length = int(self.headers.get("Content-Length", "0"))
            if not 0 < length <= 65535:
                self.reply(400, b"bad length\n")
                return
            self.query(self.rfile.read(length))

        def do_GET(self):
            url = urllib.parse.urlsplit(self.path)
            values = urllib.parse.parse_qs(url.query).get("dns")
            if url.path != "/dns-query" or not values:
                self.reply(404, b"not found\n")
                return
            data = values[0]
            self.query(base64.urlsafe_b64decode(data + "=" * (-len(data) % 4)))

    return Handler


def web_doh_handler(resolver):
    """The web server's paths, and DNS over HTTPS on /dns-query (the HTTPS server)."""
    doh = doh_handler(resolver)

    class Handler(doh, WebHandler):
        def do_GET(self):
            if self.path.startswith("/dns-query"):
                doh.do_GET(self)
            else:
                WebHandler.do_GET(self)

        def do_POST(self):
            if self.path == "/dns-query":
                doh.do_POST(self)
            else:
                WebHandler.do_POST(self)

    return Handler


def tls_context(cert, key):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(cert, key)
    return context


def https_server(address, port, handler, tls):
    """HTTP over TLS. The handshake runs in the connection's thread, so a client that connects
    and leaves (a TCP connect probe) holds nothing up."""

    class Server(http.server.ThreadingHTTPServer):
        address_family = family(address)
        allow_reuse_address = True
        daemon_threads = True

        def server_bind(self):
            socketserver.TCPServer.server_bind(self)
            self.server_name = address
            self.server_port = port

        def finish_request(self, request, client_address):
            request.settimeout(CLIENT_TIMEOUT_S)
            try:
                request = tls.wrap_socket(request, server_side=True)
            except (OSError, ssl.SSLError):
                return
            super().finish_request(request, client_address)

    return Server((address, port), handler).serve_forever


def dns_servers(address, resolver, port=53, tls=None):
    """UDP and TCP on `port`, and with `tls` DNS over TLS (853)."""
    servers = [
        dns_udp_server(address, resolver, port),
        tcp_server(address, port, stream_handler(resolver)),
    ]
    if tls is not None:
        servers.append(tcp_server(address, 853, stream_handler(resolver, tls)))
    return servers



# --- a home router: UPnP IGD, NAT-PMP, PCP (S21) -----------------------------------------------
# Every value is synthetic: the ExampleNet EX-1000 does not exist.

SSDP_GROUP = "239.255.255.250"
IGD_HTTP_PORT = 5000
IGD_TYPE = "urn:schemas-upnp-org:device:InternetGatewayDevice:1"
WAN_IP = "urn:schemas-upnp-org:service:WANIPConnection:1"
WAN_COMMON = "urn:schemas-upnp-org:service:WANCommonInterfaceConfig:1"
STARTED = time.monotonic()


def igd_description():
    return f"""<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0"><specVersion><major>1</major><minor>1</minor></specVersion>
<device><deviceType>{IGD_TYPE}</deviceType><friendlyName>ExampleNet Router</friendlyName>
<manufacturer>ExampleNet</manufacturer><modelName>EX-1000</modelName><modelNumber>1.0</modelNumber>
<UDN>uuid:00000000-0000-0000-0000-000000000001</UDN>
<serviceList><service><serviceType>{WAN_COMMON}</serviceType>
<serviceId>urn:upnp-org:serviceId:WANCommonIFC1</serviceId><controlURL>/ctl/CmnIfCfg</controlURL>
<eventSubURL>/evt/CmnIfCfg</eventSubURL><SCPDURL>/WANCfg.xml</SCPDURL></service></serviceList>
<deviceList><device><deviceType>urn:schemas-upnp-org:device:WANDevice:1</deviceType>
<deviceList><device><deviceType>urn:schemas-upnp-org:device:WANConnectionDevice:1</deviceType>
<serviceList><service><serviceType>{WAN_IP}</serviceType>
<serviceId>urn:upnp-org:serviceId:WANIPConn1</serviceId><controlURL>/ctl/IPConn</controlURL>
<eventSubURL>/evt/IPConn</eventSubURL><SCPDURL>/WANIPCn.xml</SCPDURL></service></serviceList>
</device></deviceList></device></deviceList></device></root>
"""


def igd_handler(wan):
    class Handler(QuietHandler):
        def do_GET(self):
            if self.path == "/rootDesc.xml":
                body = igd_description().encode()
                self.reply(200, body, [("Content-Type", "text/xml")])
            else:
                self.reply(404, b"not found\n")

        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            self.rfile.read(min(max(length, 0), 65536))
            action = self.headers.get("SOAPAction", "").strip('"').split("#")[-1]
            uptime = int(time.monotonic() - STARTED) + 3600
            values = {
                ("/ctl/IPConn", "GetExternalIPAddress"): {"NewExternalIPAddress": wan},
                ("/ctl/IPConn", "GetStatusInfo"): {
                    "NewConnectionStatus": "Connected",
                    "NewLastConnectionError": "ERROR_NONE",
                    "NewUptime": str(uptime),
                },
                ("/ctl/CmnIfCfg", "GetTotalBytesReceived"): {"NewTotalBytesReceived": "123456"},
                ("/ctl/CmnIfCfg", "GetTotalBytesSent"): {"NewTotalBytesSent": "654321"},
            }.get((self.path, action))
            if values is None:
                self.reply(500, b"unknown action\n")
                return
            service = WAN_IP if self.path == "/ctl/IPConn" else WAN_COMMON
            fields = "".join(f"<{k}>{v}</{k}>" for k, v in values.items())
            body = (
                '<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/">'
                f'<s:Body><u:{action}Response xmlns:u="{service}">{fields}</u:{action}Response>'
                "</s:Body></s:Envelope>"
            ).encode()
            self.reply(200, body, [("Content-Type", 'text/xml; charset="utf-8"')])

    return Handler


def ssdp_server(listen):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    # The wildcard on purpose: the search arrives both on the multicast group and unicast to the
    # router's address, and Linux delivers only one of them to a socket bound to either. This
    # runs inside the lab router's own network namespace, which has no other interfaces.
    sock.bind(("0.0.0.0", 1900))
    membership = socket.inet_aton(SSDP_GROUP) + socket.inet_aton(listen)
    sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, membership)
    answer = (
        "HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=120\r\nEXT:\r\n"
        f"LOCATION: http://{listen}:{IGD_HTTP_PORT}/rootDesc.xml\r\n"
        "SERVER: ExampleNet/1.0 UPnP/1.1\r\n"
        f"ST: {IGD_TYPE}\r\nUSN: uuid:00000000-0000-0000-0000-000000000001::{IGD_TYPE}\r\n\r\n"
    ).encode()

    def serve():
        while True:
            data, peer = sock.recvfrom(2048)
            text = data.decode("ascii", "replace")
            if text.startswith("M-SEARCH") and (IGD_TYPE in text or "ssdp:all" in text):
                sock.sendto(answer, peer)

    return serve


def natpmp_server(listen, wan):
    """NAT-PMP (RFC 6886) "external address" and PCP (RFC 6887) ANNOUNCE on port 5351."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((listen, 5351))

    def serve():
        while True:
            data, peer = sock.recvfrom(1100)
            epoch = int(time.monotonic() - STARTED) + 3600
            if data[:2] == b"\x00\x00":
                answer = struct.pack("!BBHI", 0, 128, 0, epoch) + socket.inet_aton(wan)
            elif len(data) >= 24 and data[0] == 2 and data[1] & 0x7F == 0:
                answer = struct.pack("!BBBBII", 2, 0x80, 0, 0, 0, epoch) + bytes(12)
            else:
                continue
            sock.sendto(answer, peer)

    return serve


# --- main ----------------------------------------------------------------------------------


def run(servers, ready):
    """Starts every server (already bound) in a thread, then signals readiness."""
    for serve in servers:
        threading.Thread(target=serve, daemon=True).start()
    with open(ready, "w"):
        pass
    threading.Event().wait()


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("role", choices=["inet", "dns", "portal", "igd", "https"])
    parser.add_argument("--listen", help="dns/portal: address to listen on")
    parser.add_argument("--port", type=int, help="dns: port (53); portal: port (8080)")
    parser.add_argument("--identity", help="dns: the address resolver.lab.example names")
    parser.add_argument("--cert", help="inet: TLS certificate chain (PEM) for DoT and DoH")
    parser.add_argument("--key", help="inet: the certificate's private key (PEM)")
    parser.add_argument("--wan", help="igd: the WAN address the router reports")
    parser.add_argument("--no-dnssec", action="store_true", help="dns: do not validate")
    parser.add_argument("--hijack", help="dns: answer nonexistent names with this address")
    parser.add_argument("--delay", type=int, default=0, help="dns: delay every answer (ms)")
    parser.add_argument(
        "--uncached-delay", type=int, default=0, help="dns: extra delay for a new name (ms)"
    )
    parser.add_argument("--ready", required=True, help="file to create once listening")
    args = parser.parse_args()

    servers = []
    if args.role == "inet":
        tls = tls_context(args.cert, args.key) if args.cert and args.key else None
        # The web server is also a public resolver (UDP, TCP, DoT, DoH; DoQ comes from lab-doq),
        # like the public resolvers the Quick scan and the DNS tests probe.
        public = Resolver(WEB4, whoami=True)
        for web in (WEB4, WEB6):
            servers.append(udp_echo(web, 7))
            servers.append(tcp_server(web, 7, EchoHandler))
            servers.append(http_server(web, 80, WebHandler))
            if tls is None:
                servers.append(tcp_server(web, 443, CloseHandler))
            else:
                servers.append(https_server(web, 443, web_doh_handler(public), tls))
            servers.extend(dns_servers(web, public, tls=tls))
        for resolver in (RESOLVER4, RESOLVER6):
            servers.extend(dns_servers(resolver, Resolver(RESOLVER4, whoami=True)))
            # For the diagnosis tests (S10): the resolver also accepts TCP 443.
            servers.append(tcp_server(resolver, 443, CloseHandler))
    elif args.role == "dns":
        resolver = Resolver(
            args.identity or args.listen,
            validating=not args.no_dnssec,
            hijack=args.hijack,
            delay_ms=args.delay,
            uncached_delay_ms=args.uncached_delay,
        )
        servers.extend(dns_servers(args.listen, resolver, args.port or 53))
    elif args.role == "igd":
        servers.append(ssdp_server(args.listen))
        servers.append(http_server(args.listen, IGD_HTTP_PORT, igd_handler(args.wan)))
        servers.append(natpmp_server(args.listen, args.wan))
    elif args.role == "https":
        tls = tls_context(args.cert, args.key)
        servers.append(https_server(args.listen, args.port or 8443, WebHandler, tls))
    else:
        servers.append(http_server(args.listen, args.port or 8080, PortalHandler))
    run(servers, args.ready)


if __name__ == "__main__":
    main()
