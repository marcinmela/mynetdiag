#!/usr/bin/env python3
"""privacy_guard: keep private data out of what this repository publishes.

Scans outgoing content (commits being pushed, a pull request's commits in CI,
or a Claude Code tool call) for private data: real local network identifiers
(addresses, MACs, SSIDs, hostnames), home paths, personal e-mail addresses,
secrets, sensitive files (.env, keys, packet captures, HAR files), Claude
attribution trailers and images nobody has looked at. See ADR 007.

Severity:
  BLOCK   real identifiers of this machine, secrets, sensitive files, a commit
          identity that is not a GitHub noreply address, Claude attribution
  REVIEW  generic patterns: non-documentation IPs, MACs, ASNs, e-mail addresses,
          home paths, unreviewed images. Synthetic values that are fine to
          publish go into .privacy-allowlist (repository) or
          ~/.claude/privacy/allowlist.txt (local).

Modes:
  privacy_guard.py pre-push <remote> <url>   git pre-push hook (see .githooks/)
                                             REVIEW findings pass only with PRIVACY_ACK=1
  privacy_guard.py ci <base> <head>          CI: scan <head> --not <base>
  privacy_guard.py scan-repo <repo> [revs]   dry run over history
  privacy_guard.py scan-text < file
  privacy_guard.py ack-image <path-or-blob-id>...
  privacy_guard.py identity-summary          what was detected locally (counts only)
  privacy_guard.py                           Claude Code PreToolUse hook (JSON on stdin)

Local, never committed: ~/.claude/privacy/{allowlist,denylist,reviewed-images}.txt.
Set PRIVACY_GUARD_NO_LOCAL_IDENTITY=1 to skip detecting this machine's own
identifiers (used in CI, where they are the runner's).

Python 3.9 standard library only.
"""

import ipaddress
import json
import os
import re
import shlex
import subprocess
import sys
import time

HOME = os.path.expanduser("~")
CONF_DIR = os.environ.get("PRIVACY_GUARD_CONF_DIR") or os.path.join(HOME, ".claude", "privacy")
ALLOWLIST = os.path.join(CONF_DIR, "allowlist.txt")
DENYLIST = os.path.join(CONF_DIR, "denylist.txt")
REVIEWED = os.path.join(CONF_DIR, "reviewed-images.txt")
SELF = os.path.abspath(__file__)

MAX_SCAN_BYTES = 30 * 1024 * 1024
MAX_FILE_BYTES = 2 * 1024 * 1024
SUBPROC_TIMEOUT = 25
MAX_REPORT = 40

BLOCK = "BLOCK"
REVIEW = "REVIEW"

# --------------------------------------------------------------------------
# Built-in allowlist: documentation ranges and well-known public services
# --------------------------------------------------------------------------

DOC_V4_NETS = [ipaddress.ip_network(n) for n in (
    "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24",  # RFC 5737
    "198.18.0.0/15",                                        # RFC 2544 benchmarking
    "127.0.0.0/8", "0.0.0.0/8", "224.0.0.0/4", "240.0.0.0/4",
)]
PUBLIC_RESOLVERS_V4 = {
    "1.1.1.1", "1.0.0.1", "1.1.1.2", "1.0.0.2", "1.1.1.3", "1.0.0.3",
    "8.8.8.8", "8.8.4.4", "9.9.9.9", "149.112.112.112", "9.9.9.10",
    "208.67.222.222", "208.67.220.220", "94.140.14.14", "94.140.15.15",
    "76.76.2.0", "76.76.10.0", "185.228.168.9", "185.228.169.9",
    "169.254.169.254",  # generic cloud metadata address
}
RANGE_BASES_V4 = {
    "10.0.0.0", "172.16.0.0", "192.168.0.0", "100.64.0.0", "169.254.0.0",
    "192.0.0.0", "198.18.0.0", "255.255.255.255", "255.255.255.0",
    "255.255.0.0", "255.0.0.0",
}
DOC_V6_NETS = [ipaddress.ip_network(n) for n in (
    "2001:db8::/32", "3fff::/20", "ff00::/8", "::/127", "::ffff:0:0/96", "64:ff9b::/96",
)]
PUBLIC_RESOLVERS_V6 = {str(ipaddress.ip_address(a)) for a in (
    "2606:4700:4700::1111", "2606:4700:4700::1001", "2001:4860:4860::8888",
    "2001:4860:4860::8844", "2620:fe::fe", "2620:fe::9", "2620:119:35::35",
    "2620:119:53::53",
)}
ALLOWED_MACS = {"00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff", "aa:bb:cc:dd:ee:ff",
                "11:22:33:44:55:66", "12:34:56:78:9a:bc", "01:23:45:67:89:ab"}
ALLOWED_MAC_PREFIXES = ("00:00:5e:00:53:", "01:00:5e:90:10:", "01:00:5e:", "33:33:")
DOC_ASNS = [(64496, 64511), (65536, 65551), (64512, 65534), (4200000000, 4294967294), (0, 0)]
ALLOWED_EMAIL_DOMAINS = ("users.noreply.github.com", "noreply.github.com", "example.com",
                         "example.org", "example.net")
ALLOWED_EMAIL_TLDS = (".example", ".test", ".invalid", ".localhost", ".local")
# GitHub service addresses; support@ is in the Signed-off-by trailer of every Dependabot commit
ALLOWED_EMAILS = {"git@github.com", "noreply@github.com", "support@github.com", "noreply@anthropic.com"}
PERSONAL_EMAIL_DOMAINS = re.compile(
    r"@(gmail|googlemail|outlook|hotmail|live|msn|icloud|me|mac|yahoo|ymail|aol|proton|protonmail|pm|gmx|"
    r"wp|o2|onet|op|interia|poczta|tlen|vp|autograf|buziaczek|int|go2|spoko|amorki|tutanota|tuta|zoho|"
    r"yandex|mail|fastmail|hey)\.[a-z.]{2,}$", re.I)
PLACEHOLDER_USERS = {"shared", "runner", "you", "user", "username", "your-name", "yourname",
                     "your_name", "me", "example", "name", "someone", "ubuntu", "vagrant",
                     "linuxbrew", "admin", "jdoe", "john", "jane", "alice", "bob", "builder",
                     "github", "circleci", "travis", "build", "dev", "developer", "foo", "test"}

IMAGE_EXT = re.compile(r"\.(png|jpe?g|gif|webp|bmp|tiff?|heic|heif|ico|icns|pdf|psd|mov|mp4|m4v|webm|avi)$", re.I)
EXIF_EXT = re.compile(r"\.(jpe?g|heic|heif|tiff?)$", re.I)

SENSITIVE_FILES = [
    (re.compile(r"(^|/)\.env(\.(?!example$|sample$|template$|dist$|defaults?$)[^/]+)?$"), BLOCK, ".env file (secrets/config)"),
    (re.compile(r"\.(pem|key|p12|pfx|jks|keystore|kdbx|ppk|asc|gpg)$", re.I), BLOCK, "key/certificate/keystore file"),
    (re.compile(r"(^|/)id_(rsa|dsa|ecdsa|ed25519)(?!\.pub$)[^/]*$"), BLOCK, "SSH private key"),
    (re.compile(r"(^|/)(\.netrc|\.git-credentials|\.pgpass|\.htpasswd)$"), BLOCK, "credentials file"),
    (re.compile(r"(^|/)(credentials|secrets?|service[-_]account)[^/]*\.(json|ya?ml|toml|ini)$", re.I), BLOCK, "credentials file"),
    (re.compile(r"(^|/)\.aws/credentials$|(^|/)\.docker/config\.json$"), BLOCK, "credentials file"),
    (re.compile(r"(^|/)\.claude/settings\.local\.json$"), BLOCK, "local Claude settings"),
    (re.compile(r"\.(pcap|pcapng|cap|har|dmp|core)$", re.I), BLOCK, "packet capture / HAR / dump (real traffic)"),
    (re.compile(r"(^|/)\.npmrc$|(^|/)\.pypirc$"), REVIEW, "package registry config (may hold tokens)"),
    (re.compile(r"\.(sqlite3?|db|log)$", re.I), REVIEW, "database/log file (may hold captured real data)"),
]

SECRET_PATTERNS = [
    (re.compile(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----"), "private key"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"), "GitHub token"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{40,}\b"), "GitHub fine-grained token"),
    (re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), "AWS access key id"),
    (re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}"), "Slack token"),
    (re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}"), "Anthropic API key"),
    (re.compile(r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{32,}"), "OpenAI-style API key"),
    (re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"), "Google API key"),
    (re.compile(r"\b[sr]k_live_[0-9A-Za-z]{20,}"), "Stripe live key"),
    (re.compile(r"\bglpat-[0-9A-Za-z_-]{20,}"), "GitLab token"),
    (re.compile(r"\bnpm_[A-Za-z0-9]{36}\b"), "npm token"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"), "JWT"),
    (re.compile(r"https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+"), "Slack webhook"),
    (re.compile(r"https://(?:discord|discordapp)\.com/api/webhooks/\d+/[\w-]+"), "Discord webhook"),
]
PLACEHOLDER_SECRET = re.compile(r"(?i)(example|placeholder|changeme|change-me|dummy|fake|xxxx|\*\*\*|redacted|<|\$\{|\$\(|your[-_]|test|sample|not-a-real)")
SOFT_SECRET_PATTERNS = [
    (re.compile(r"(?i)\b(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?key)\b[\"']?\s*[:=]\s*[\"']?([^\s\"'<>{}$,;]{8,})"), "hard-coded credential"),
    (re.compile(r"(?i)\bauthorization:\s*(?:bearer|basic|token)\s+([A-Za-z0-9._~+/=-]{16,})"), "Authorization header value"),
    (re.compile(r"(?i)\b(?:set-)?cookie:\s*([^\s=;]+=[^\s;]{8,})"), "cookie value"),
    (re.compile(r"\b[a-z][a-z0-9+.-]*://([^/\s:@]+:[^/\s@]+)@"), "credentials in URL"),
]
VENDOR_SSID = re.compile(
    r"\b(UPC\d{6,}|Orange[_-](?:Swiatlowod|Funbox|Livebox)[\w-]*|FunBox\d?-[0-9A-F]{4}|Livebox-[0-9A-F]{4}|"
    r"NETIA(?:SPOT)?-[0-9A-F]{4,}|Play[_-]Internet[\w-]*|Vectra-WiFi-[0-9A-F]+|TP-Link_[0-9A-F]{4}(?:_5G)?|"
    r"HUAWEI-[0-9A-Za-z]{4,}|FRITZ!Box \d{4}[ \w]*|Tenda_[0-9A-F]{6}|NETGEAR\d{2}(?:-5G)?|Linksys\d{5}|"
    r"dlink-[0-9A-F]{4}|MikroTik-[0-9A-F]{6}|Xiaomi_[0-9A-F]{4}|ASUS_[0-9A-F]{2}(?:_5G)?|INEA-[0-9A-F]{4}|"
    r"Toya[\w-]*\d{3,}|DIRECT-[A-Za-z0-9]{2}-[\w-]+)\b")
LAN_HOSTNAME = re.compile(r"(?<![.\w-])([A-Za-z0-9][A-Za-z0-9-]{1,62}(?:\.[A-Za-z0-9-]+)*\.(?:local|lan|localdomain|home\.arpa|fritz\.box|internal))\b")
GENERIC_LAN_HOST = re.compile(r"^(example|host|myhost|my-host|router|printer|device|nas|gateway|server|laptop|desktop|mac|macbook|pc|test|foo|bar|demo|sample|localhost|lagtrail|mynetdiag)[\w-]*\.", re.I)

CLAUDE_TRAILER = re.compile(r"(?i)^\s*co-authored-by:.*(claude|anthropic)")
CLAUDE_FOOTER = re.compile(r"(?i)generated with \[?claude( code)?\]?")
EMBEDDED_IMAGE = re.compile(r"data:image/[a-z+.-]+;base64,[A-Za-z0-9+/=]{40,}")
IPV4_RE = re.compile(r"(?<![\w.])(\d{1,3}(?:\.\d{1,3}){3})(/\d{1,2})?(?![\w]|\.\d)")
IPV6_RE = re.compile(r"(?<![\w:.])((?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4})(/\d{1,3})?(?![\w:])")
MAC_RE = re.compile(r"(?<![0-9A-Fa-f:-])([0-9A-Fa-f]{2}([:-])(?:[0-9A-Fa-f]{2}\2){4}[0-9A-Fa-f]{2})(?![0-9A-Fa-f:-])")
ASN_RE = re.compile(r"\bASN?[ :#-]?(\d{2,10})\b")
EMAIL_RE = re.compile(r"(?<![\w.+-])([A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,})\b")
HOME_RE = re.compile(r"(?:/Users/|/home/|[A-Za-z]:\\\\?Users\\\\?)([A-Za-z0-9_][A-Za-z0-9._-]*)")
VERSION_PREFIX = re.compile(r"(?:[A-Za-z]/|[vV]|version[ =:]?|ver[ =:.]?)$", re.I)


# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------

def run(args, cwd=None, timeout=SUBPROC_TIMEOUT, binary=False):
    try:
        r = subprocess.run(args, cwd=cwd, capture_output=True, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired) as e:
        return 127, (b"" if binary else ""), str(e)
    out = r.stdout if binary else r.stdout.decode("utf-8", "replace")
    return r.returncode, out, r.stderr.decode("utf-8", "replace")


def git(repo, *args, binary=False):
    return run(["git", "-C", repo] + list(args), binary=binary)


def read_lines(path):
    try:
        with open(path, encoding="utf-8") as f:
            return [l.strip() for l in f if l.strip() and not l.strip().startswith("#")]
    except OSError:
        return []


class Findings:
    def __init__(self):
        self.items = []
        self.seen = set()
        self.truncated = False

    def add(self, level, kind, where, value, hint=""):
        key = (level, kind, value, where.split(":")[0])
        if key in self.seen:
            return
        self.seen.add(key)
        self.items.append({"level": level, "kind": kind, "where": where, "value": value, "hint": hint})

    @property
    def has_block(self):
        return any(i["level"] == BLOCK for i in self.items)


# --------------------------------------------------------------------------
# identity of this machine (detected at run time, never stored)
# --------------------------------------------------------------------------

def detect_identity():
    fake = os.environ.get("PRIVACY_GUARD_IDENTITY_JSON")
    if fake:
        with open(fake, encoding="utf-8") as f:
            d = json.load(f)
        ident = {k: set(d.get(k, [])) for k in
                 ("usernames", "fullnames", "hostnames", "ipv4", "ipv6", "macs", "ssids", "emails", "literals")}
        ident["nets"] = [ipaddress.ip_network(n, strict=False) for n in d.get("nets", [])]
        add_denylist(ident)
        return ident

    ident = {k: set() for k in ("usernames", "fullnames", "hostnames", "ipv4", "ipv6", "macs", "ssids", "emails", "literals")}
    ident["nets"] = []
    if os.environ.get("PRIVACY_GUARD_NO_LOCAL_IDENTITY"):
        add_denylist(ident)
        return ident
    for u in (os.environ.get("USER"), os.environ.get("LOGNAME"), os.path.basename(HOME)):
        if u and len(u) >= 3:
            ident["usernames"].add(u)
    rc, out, _ = run(["id", "-F"], timeout=5)
    if rc == 0 and len(out.strip()) >= 4:
        ident["fullnames"].add(out.strip())
    for key in ("ComputerName", "LocalHostName", "HostName"):
        rc, out, _ = run(["scutil", "--get", key], timeout=5)
        if rc == 0 and len(out.strip()) >= 3:
            ident["hostnames"].add(out.strip())
    rc, out, _ = run(["hostname"], timeout=5)
    if rc == 0 and len(out.strip()) >= 3:
        h = out.strip()
        ident["hostnames"].add(h)
        if "." in h:
            ident["hostnames"].add(h.split(".")[0])
    ident["hostnames"] = {h for h in ident["hostnames"] if h.lower() not in ("localhost", "mac", "macbook")}

    rc, out, _ = run(["ifconfig"], timeout=5)
    if rc == 0:
        for a, mask in re.findall(r"inet (\d+\.\d+\.\d+\.\d+) netmask (0x[0-9a-f]+)", out):
            if a.startswith("127."):
                continue
            ident["ipv4"].add(a)
            plen = bin(int(mask, 16)).count("1")
            ident["nets"].append(ipaddress.ip_network("%s/%d" % (a, max(plen, 16)), strict=False))
        for a in re.findall(r"inet6 ([0-9a-f:]+)", out):
            try:
                ip = ipaddress.ip_address(a)
            except ValueError:
                continue
            if not ip.is_loopback:
                ident["ipv6"].add(str(ip))
        for m in re.findall(r"ether ([0-9a-f:]{17})", out):
            if m not in ALLOWED_MACS:
                ident["macs"].add(m.lower())
    for args in (["route", "-n", "get", "default"], ["route", "-n", "get", "-inet6", "default"]):
        rc, out, _ = run(args, timeout=5)
        m = re.search(r"gateway: (\S+)", out or "")
        if m:
            gw = m.group(1).split("%")[0]
            try:
                ident["ipv4" if ":" not in gw else "ipv6"].add(str(ipaddress.ip_address(gw)))
            except ValueError:
                pass
            if ":" not in gw:
                rc2, out2, _ = run(["arp", "-n", gw], timeout=5)
                mm = re.search(r" at ([0-9a-f:]+) ", out2 or "")
                if mm:
                    ident["macs"].add(":".join(p.zfill(2) for p in mm.group(1).split(":")).lower())
    rc, out, _ = run(["scutil", "--dns"], timeout=5)
    for ns in set(re.findall(r"nameserver\[\d+\] : (\S+)", out or "")):
        try:
            ip = ipaddress.ip_address(ns.split("%")[0])
        except ValueError:
            continue
        if str(ip) not in PUBLIC_RESOLVERS_V4 and str(ip) not in PUBLIC_RESOLVERS_V6 and not ip.is_loopback:
            ident["ipv4" if ip.version == 4 else "ipv6"].add(str(ip))
    for iface in ("en0", "en1"):
        rc, out, _ = run(["ipconfig", "getsummary", iface], timeout=5)
        m = re.search(r"^\s*SSID : (.+)$", out or "", re.M)
        if m and "redacted" not in m.group(1).lower():
            ident["ssids"].add(m.group(1).strip())
    for scope in ("--global", "--system"):
        rc, out, _ = run(["git", "config", scope, "user.email"], timeout=5)
        e = out.strip()
        if e and not is_noreply(e, ("users.noreply.github.com", "noreply.github.com")):
            ident["emails"].add(e)
    add_denylist(ident)
    return ident


def add_denylist(ident):
    for v in read_lines(DENYLIST):
        try:
            if "/" in v:
                ident["nets"].append(ipaddress.ip_network(v, strict=False))
                continue
            ip = ipaddress.ip_address(v)
            ident["ipv4" if ip.version == 4 else "ipv6"].add(str(ip))
            continue
        except ValueError:
            pass
        if MAC_RE.fullmatch(v):
            ident["macs"].add(v.lower().replace("-", ":"))
        elif "@" in v:
            ident["emails"].add(v)
        elif len(v) >= 3:
            ident["literals"].add(v)


def load_allowlist(repo=None):
    lits, nets, regexes = set(), [], []
    entries = read_lines(ALLOWLIST)
    if repo:
        entries += read_lines(os.path.join(repo, ".privacy-allowlist"))
    for v in entries:
        if v.startswith("re:"):
            try:
                regexes.append(re.compile(v[3:]))
            except re.error:
                pass
            continue
        try:
            nets.append(ipaddress.ip_network(v, strict=False))
            continue
        except ValueError:
            pass
        lits.add(v.lower())
    return {"lits": lits, "nets": nets, "res": regexes}


def allowed_by_list(value, allow):
    v = value.strip()
    if v.lower() in allow["lits"]:
        return True
    try:
        ip = ipaddress.ip_address(v.split("/")[0])
        if any(ip.version == n.version and ip in n for n in allow["nets"]):
            return True
    except ValueError:
        pass
    return any(r.search(v) for r in allow["res"])


# --------------------------------------------------------------------------
# text scanning
# --------------------------------------------------------------------------

def word_in(needle, hay_lower):
    n = needle.lower()
    i = hay_lower.find(n)
    while i >= 0:
        before = hay_lower[i - 1] if i > 0 else " "
        after = hay_lower[i + len(n)] if i + len(n) < len(hay_lower) else " "
        if not (before.isalnum() or before == "_") and not (after.isalnum() or after == "_"):
            return True
        i = hay_lower.find(n, i + 1)
    return False


def scan_line(line, where, ident, allow, F):
    if len(line) > 20000:
        line = line[:20000]
    low = line.lower()

    if CLAUDE_TRAILER.search(line):
        F.add(BLOCK, "Claude co-author trailer (the user does not want Claude attribution)", where, line.strip()[:60],
              "remove the trailer (amend/reword the commit)")
    elif CLAUDE_FOOTER.search(line):
        F.add(REVIEW, "Claude Code attribution line", where, line.strip()[:60], "remove it")

    for rx, name in SECRET_PATTERNS:
        m = rx.search(line)
        if m and not PLACEHOLDER_SECRET.search(m.group(0)):
            F.add(BLOCK, "secret: " + name, where, m.group(0)[:12] + "...")
    for rx, name in SOFT_SECRET_PATTERNS:
        for m in rx.finditer(line):
            val = m.group(1)
            if PLACEHOLDER_SECRET.search(val) or allowed_by_list(val, allow):
                continue
            if re.fullmatch(r"[A-Za-z_][\w.]*(\(\))?", val) and not re.search(r"\d", val):
                continue  # looks like a variable name, not a value
            F.add(REVIEW, name, where, val[:24])

    for s in ident["ssids"]:
        if word_in(s, low):
            F.add(BLOCK, "real Wi-Fi SSID of this machine", where, s)
    for h in ident["hostnames"]:
        if len(h) >= 4 and word_in(h, low):
            F.add(BLOCK, "real hostname of this machine", where, h)
    for n in ident["fullnames"]:
        if word_in(n, low):
            F.add(REVIEW, "real full name of the account owner", where, n)
    for e in ident["emails"]:
        if e.lower() in low:
            F.add(BLOCK, "personal e-mail address", where, e)
    for lit in ident["literals"]:
        if word_in(lit, low):
            F.add(BLOCK, "value from the private denylist", where, lit)

    for m in HOME_RE.finditer(line):
        user = m.group(1)
        if user in ident["usernames"]:
            F.add(BLOCK, "home path with the real username", where, m.group(0))
        elif user.lower() not in PLACEHOLDER_USERS and not allowed_by_list(m.group(0), allow):
            F.add(REVIEW, "home path with a username", where, m.group(0), "use /Users/<user> or ~")
    for u in ident["usernames"]:
        for pat in (r"~" + re.escape(u) + r"\b", r"\b" + re.escape(u) + r"@[A-Za-z0-9-]+[:\s]"):
            if re.search(pat, line):
                F.add(BLOCK, "real username (prompt or ~user)", where, u)

    for m in IPV4_RE.finditer(line):
        check_ipv4(m, line, where, ident, allow, F)
    if ":" in line:
        for m in IPV6_RE.finditer(line):
            check_ipv6(m.group(1), m.group(2), where, ident, allow, F)
        for m in MAC_RE.finditer(line):
            check_mac(m.group(1), where, ident, allow, F)
    elif "-" in line:
        for m in MAC_RE.finditer(line):
            check_mac(m.group(1), where, ident, allow, F)

    for m in ASN_RE.finditer(line):
        n = int(m.group(1))
        if any(a <= n <= b for a, b in DOC_ASNS) or allowed_by_list(m.group(0), allow):
            continue
        F.add(REVIEW, "AS number outside the documentation range", where, m.group(0), "use AS64496-AS64511")

    if "@" in line:
        for m in EMAIL_RE.finditer(line):
            check_email(m.group(1), where, ident, allow, F)

    for m in LAN_HOSTNAME.finditer(line):
        h = m.group(1)
        if GENERIC_LAN_HOST.match(h) or allowed_by_list(h, allow):
            continue
        if re.match(r"^[\w-]+\.(?:rs|ts|js|py|md|json|toml|lock|log)\.local$", h):
            continue
        F.add(REVIEW, "LAN hostname", where, h, "use router.local / host.example")
    for m in VENDOR_SSID.finditer(line):
        if not allowed_by_list(m.group(0), allow):
            F.add(REVIEW, "router-default style SSID/device name", where, m.group(0), "use ExampleNet / Example-5G")

    if EMBEDDED_IMAGE.search(line):
        F.add(REVIEW, "embedded raster image (base64) - cannot be checked automatically", where, "data:image/...;base64")


def check_ipv4(m, line, where, ident, allow, F):
    s, prefix = m.group(1), m.group(2)
    start = m.start(1)
    if VERSION_PREFIX.search(line[max(0, start - 9):start]):
        return
    try:
        ip = ipaddress.IPv4Address(s)
    except ValueError:
        return
    v = str(ip)
    if prefix:
        try:
            net = ipaddress.ip_network(v + prefix, strict=False)
        except ValueError:
            net = None
        if net is not None:
            if any(net.subnet_of(n) for n in DOC_V4_NETS):
                return
            special = net.is_private or net.subnet_of(ipaddress.ip_network("100.64.0.0/10")) or net.is_reserved
            generic = special and net.prefixlen <= 16 and int(net.network_address) == int(ip)
            if not generic and any(net.overlaps(n) for n in ident["nets"]):
                F.add(BLOCK, "network overlapping this machine's real LAN", where, v + prefix)
                return
            if generic or allowed_by_list(v + prefix, allow) or allowed_by_list(v, allow):
                return  # generic range definition such as 10.0.0.0/8 or 172.16.0.0/12
            if net.is_private or net.subnet_of(ipaddress.ip_network("100.64.0.0/10")):
                F.add(REVIEW, "private/CGNAT network (not RFC 5737)", where, v + prefix,
                      "use 192.0.2.0/24 / 198.51.100.0/24 / 203.0.113.0/24")
            else:
                F.add(REVIEW, "public network prefix (could be the ISP's)", where, v + prefix,
                      "use 192.0.2.0/24 / 198.51.100.0/24 / 203.0.113.0/24")
            return
    if v in ident["ipv4"]:
        F.add(BLOCK, "real address of this machine/network (interface, gateway or DNS)", where, v)
        return
    if any(ip in n for n in ident["nets"]):
        F.add(BLOCK, "address inside this machine's real LAN subnet", where, v)
        return
    if v in PUBLIC_RESOLVERS_V4 or v in RANGE_BASES_V4 or any(ip in n for n in DOC_V4_NETS):
        return
    if v.startswith("255.") or (v.endswith(".0") and v.count(".0") >= 2 and ip.is_private):
        return
    if allowed_by_list(v, allow):
        return
    if ip.is_private or ipaddress.ip_network("100.64.0.0/10").supernet_of(ipaddress.ip_network(v + "/32")):
        F.add(REVIEW, "private/CGNAT address (not RFC 5737)", where, v,
              "use 192.0.2.x / 198.51.100.x / 203.0.113.x, or allowlist a synthetic LAN placeholder")
    else:
        F.add(REVIEW, "public IP address (not a doc range or well-known resolver)", where, v,
              "use 192.0.2.x / 198.51.100.x / 203.0.113.x")


def check_ipv6(s, prefix, where, ident, allow, F):
    if s.count(":") < 2:
        return
    try:
        ip = ipaddress.IPv6Address(s)
    except ValueError:
        return
    v = str(ip)
    if prefix:
        try:
            net = ipaddress.ip_network(s + prefix, strict=True)
            if net.prefixlen <= 16:
                return  # generic range definition such as 2000::/3 or fc00::/7
        except ValueError:
            pass
    if v in ident["ipv6"]:
        F.add(BLOCK, "real IPv6 address of this machine/network", where, v)
        return
    if v in PUBLIC_RESOLVERS_V6 or any(ip in n for n in DOC_V6_NETS):
        return
    in_scope = (ip in ipaddress.ip_network("2000::/3") or ip in ipaddress.ip_network("fc00::/7")
                or (ip in ipaddress.ip_network("fe80::/10") and int(ip) & ((1 << 64) - 1) > 0xffff))
    if not in_scope or allowed_by_list(v, allow):
        return
    F.add(REVIEW, "IPv6 address outside 2001:db8::/32", where, v, "use 2001:db8::/32")


def check_mac(s, where, ident, allow, F):
    v = s.lower().replace("-", ":")
    if v in ident["macs"]:
        F.add(BLOCK, "real MAC address (this machine or its router)", where, s)
        return
    if v in ALLOWED_MACS or v.startswith(ALLOWED_MAC_PREFIXES) or allowed_by_list(v, allow):
        return
    F.add(REVIEW, "MAC address outside the documentation range", where, s, "use 00:00:5e:00:53:xx (RFC 7042)")


def check_email(e, where, ident, allow, F):
    low = e.lower()
    dom = low.split("@", 1)[1]
    if low in ALLOWED_EMAILS or dom.endswith(ALLOWED_EMAIL_DOMAINS) or dom.endswith(ALLOWED_EMAIL_TLDS):
        return
    if re.search(r"\.(png|jpe?g|svg|gif|webp|js|ts|css)$", low):
        return  # e.g. icon@2x.png
    if PERSONAL_EMAIL_DOMAINS.search(low):
        F.add(BLOCK, "personal e-mail address", where, e, "use the GitHub noreply address or user@example.com")
        return
    if allowed_by_list(e, allow):
        return
    F.add(REVIEW, "e-mail address", where, e, "use user@example.com")


def scan_text(text, where, ident, allow, F):
    for i, line in enumerate(text.splitlines(), 1):
        scan_line(line, "%s:%d" % (where, i), ident, allow, F)


def check_path(path, where, ident, allow, F):
    for rx, level, label in SENSITIVE_FILES:
        if rx.search(path):
            F.add(level, "sensitive file: " + label, where, path)
            break
    scan_line(path, where + " (file name)", ident, allow, F)


# --------------------------------------------------------------------------
# git content
# --------------------------------------------------------------------------

def reviewed_blobs():
    out = set()
    for l in read_lines(REVIEWED):
        out.add(l.split()[0])
    return out


def note_binary(path, blob, where, F, reviewed):
    if blob and blob in reviewed:
        return
    label = "image" if IMAGE_EXT.search(path) else "binary file"
    hint = "look at it (Read tool), then: python3 %s ack-image %s" % (SELF, blob or path)
    if EXIF_EXT.search(path):
        hint += " ; also strip EXIF/GPS metadata"
    F.add(REVIEW, "unreviewed %s (screenshots can show addresses, SSIDs, names, tabs)" % label, where,
          "%s blob %s" % (path, (blob or "?")[:12]), hint)


def scan_diff(diff, label, ident, allow, F, reviewed):
    """Scan unified diff text (with --full-index). Only added lines count."""
    cur = None
    lineno = 0
    new_blob = None
    for raw in diff.splitlines():
        if raw.startswith("diff --git "):
            m = re.match(r"diff --git a/(.*) b/(.*)$", raw)
            cur = m.group(2) if m else raw[11:]
            new_blob = None
            lineno = 0
            continue
        if raw.startswith("index ") and cur:
            m = re.match(r"index [0-9a-f]+\.\.([0-9a-f]+)", raw)
            new_blob = m.group(1) if m else None
            if new_blob and set(new_blob) == {"0"}:
                new_blob = None
            continue
        if raw.startswith("+++ "):
            p = raw[4:]
            if p != "/dev/null":
                cur = p[2:] if p.startswith("b/") else p
                check_path(cur, "%s %s" % (label, cur), ident, allow, F)
            continue
        if raw.startswith("--- "):
            continue
        if raw.startswith("Binary files ") or raw.startswith("GIT binary patch"):
            m = re.match(r"Binary files .* and (?:b/)?(.*) differ$", raw)
            path = m.group(1) if m else cur
            if path and path != "/dev/null":
                check_path(path, "%s %s" % (label, path), ident, allow, F)
                note_binary(path, new_blob, "%s %s" % (label, path), F, reviewed)
            continue
        if raw.startswith("rename to ") or raw.startswith("copy to "):
            p = raw.split(" to ", 1)[1]
            check_path(p, "%s %s" % (label, p), ident, allow, F)
            continue
        if raw.startswith("@@"):
            m = re.match(r"@@ -\d+(?:,\d+)? \+(\d+)", raw)
            lineno = int(m.group(1)) if m else 0
            continue
        if raw.startswith("+"):
            scan_line(raw[1:], "%s %s:%d" % (label, cur, lineno), ident, allow, F)
            lineno += 1
        elif raw.startswith(" "):
            lineno += 1


def is_binary_bytes(b):
    return b"\0" in b[:8000]


def scan_untracked(repo, ident, allow, F, reviewed):
    rc, out, _ = git(repo, "ls-files", "--others", "--exclude-standard", "-z")
    if rc != 0:
        return
    for rel in [p for p in out.split("\0") if p]:
        full = os.path.join(repo, rel)
        where = "untracked %s" % rel
        check_path(rel, where, ident, allow, F)
        try:
            if os.path.getsize(full) > MAX_FILE_BYTES:
                F.add(REVIEW, "large untracked file not scanned", where, rel)
                continue
            with open(full, "rb") as f:
                data = f.read()
        except OSError:
            continue
        if is_binary_bytes(data):
            rc, blob, _ = git(repo, "hash-object", "--", rel)
            note_binary(rel, blob.strip(), where, F, reviewed)
        else:
            scan_text(data.decode("utf-8", "replace"), where, ident, allow, F)


def github_remote(repo, remote=None):
    rc, out, _ = git(repo, "remote", "-v")
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 2 and (remote is None or parts[0] == remote or parts[1] == remote):
            if "github.com" in parts[1]:
                return True
    return remote is not None and "github.com" in remote


def check_ident_env(repo, F, where):
    for var in ("GIT_AUTHOR_IDENT", "GIT_COMMITTER_IDENT"):
        rc, out, _ = git(repo, "var", var)
        m = re.search(r"<([^>]*)>", out)
        if m and not is_noreply(m.group(1)):
            F.add(BLOCK, "commit identity is not the GitHub noreply address", where,
                  "%s=%s" % (var, m.group(1)), "git config user.email <id>+<login>@users.noreply.github.com")


def scan_commit_cmd(repo, wt_mode, ident, allow, F, reviewed):
    label = "working tree" if wt_mode else "staged"
    has_head = git(repo, "rev-parse", "--verify", "-q", "HEAD")[0] == 0
    if wt_mode and has_head:
        rc, diff, err = git(repo, "diff", "HEAD", "--full-index", "--no-color", "--no-ext-diff", "-M")
    else:
        rc, diff, err = git(repo, "diff", "--cached", "--full-index", "--no-color", "--no-ext-diff", "-M")
        if wt_mode:
            rc2, d2, _ = git(repo, "diff", "--full-index", "--no-color", "--no-ext-diff")
            diff += "\n" + d2
    if rc != 0:
        F.add(REVIEW, "could not read the diff to commit", label, err.strip()[:120])
        return
    if len(diff) > MAX_SCAN_BYTES:
        F.add(REVIEW, "diff too large to scan completely", label, "%d bytes" % len(diff))
        diff = diff[:MAX_SCAN_BYTES]
    scan_diff(diff, label, ident, allow, F, reviewed)
    if wt_mode:
        scan_untracked(repo, ident, allow, F, reviewed)
    if github_remote(repo):
        check_ident_env(repo, F, "commit identity")


def scan_revs(repo, revs, exclude, ident, allow, F, reviewed, remote_is_github=True):
    base = ["log", "--no-color", "--no-ext-diff", "--full-index", "-p", "-M", "--diff-merges=first-parent"]
    fmt = "--format=%x1ecommit %H%n%ae%n%ce%n%an%n%cn%n%B%x1f"
    args = base + [fmt] + revs + (["--not"] + exclude if exclude else [])
    rc, out, err = git(repo, *args)
    if rc != 0:
        F.add(REVIEW, "could not list outgoing commits", "push", err.strip()[:160])
        return 0
    if len(out) > MAX_SCAN_BYTES:
        F.add(REVIEW, "outgoing history too large to scan completely", "push", "%d bytes" % len(out))
        out = out[:MAX_SCAN_BYTES]
    n = 0
    for chunk in out.split("\x1e"):
        if not chunk.strip():
            continue
        head, _, diff = chunk.partition("\x1f")
        lines = head.split("\n")
        if not lines[0].startswith("commit "):
            continue
        n += 1
        sha = lines[0][7:19]
        ae, ce, an, cn = (lines + ["", "", "", ""])[1:5]
        msg = "\n".join(lines[5:])
        label = "commit %s" % sha
        if remote_is_github:
            for who, e in (("author", ae), ("committer", ce)):
                if e and not is_noreply(e) and not (
                        who == "committer" and e.lower() == "noreply@github.com") and not allowed_by_list(e, allow):
                    F.add(BLOCK, "%s e-mail is not the GitHub noreply address" % who, label, e,
                          "rewrite with the noreply identity before pushing")
        for name in (an, cn):
            scan_line(name, label + " (author name)", ident, allow, F)
        scan_text(msg, label + " message", ident, allow, F)
        scan_diff(diff, label, ident, allow, F, reviewed)
    return n


# --------------------------------------------------------------------------
# command parsing
# --------------------------------------------------------------------------

def split_segments(cmd):
    """Quote- and heredoc-aware split of a shell command into simple commands."""
    segs, buf = [], []
    i, n = 0, len(cmd)
    sq = dq = False
    pending_heredocs = []
    while i < n:
        c = cmd[i]
        if sq:
            buf.append(c)
            if c == "'":
                sq = False
            i += 1
            continue
        if dq:
            buf.append(c)
            if c == "\\" and i + 1 < n:
                buf.append(cmd[i + 1])
                i += 2
                continue
            if c == '"':
                dq = False
            i += 1
            continue
        if c == "\\" and i + 1 < n:
            buf.append(c + cmd[i + 1])
            i += 2
            continue
        if c == "'":
            sq = True
            buf.append(c)
            i += 1
            continue
        if c == '"':
            dq = True
            buf.append(c)
            i += 1
            continue
        if cmd.startswith("<<", i) and not cmd.startswith("<<<", i):
            m = re.match(r"<<-?\s*(['\"]?)([A-Za-z_][\w]*)\1", cmd[i:])
            if m:
                pending_heredocs.append(m.group(2))
                buf.append(m.group(0))
                i += len(m.group(0))
                continue
        if c == "\n":
            if pending_heredocs:
                body = []
                j = i + 1
                for delim in pending_heredocs:
                    while j < n:
                        k = cmd.find("\n", j)
                        k = n if k < 0 else k
                        line = cmd[j:k]
                        j = k + 1
                        if line.strip() == delim:
                            break
                        body.append(line)
                pending_heredocs = []
                buf.append("\n" + "\n".join(body) + "\n")
                i = j
                segs.append("".join(buf))
                buf = []
                continue
            segs.append("".join(buf))
            buf = []
            i += 1
            continue
        if c == "&" and ((buf and buf[-1] in "<>") or cmd.startswith("&>", i)):
            buf.append(c)  # redirection such as 2>&1 or &>file, not a separator
            i += 1
            continue
        if c in ";|&()":
            segs.append("".join(buf))
            buf = []
            i += 2 if cmd[i:i + 2] in ("&&", "||", ";;") else 1
            continue
        buf.append(c)
        i += 1
    segs.append("".join(buf))
    return [s.strip() for s in segs if s.strip()]


REDIRECT_RE = re.compile(r"^(\d*|&)(>>?|<<?<?|>&|<&|>\|)(.*)$")


def tokens(seg):
    try:
        raw = shlex.split(seg, comments=False, posix=True)
    except ValueError:
        raw = seg.split()
    out, skip = [], False
    for t in raw:
        if skip:
            skip = False
            continue
        m = REDIRECT_RE.match(t)
        if m:
            if not m.group(3) and m.group(2) not in (">&", "<&"):
                skip = True  # target is the next token
            continue
        out.append(t)
    return out


def expand_path(p, cwd):
    if p is None:
        return None
    if "$" in p or "`" in p:
        p2 = p.replace("${HOME}", HOME).replace("$HOME", HOME)
        if "$" in p2 or "`" in p2:
            return None
        p = p2
    p = os.path.expanduser(p)
    if not os.path.isabs(p):
        if cwd is None:
            return None
        p = os.path.join(cwd, p)
    return os.path.normpath(p)


GH_OUTWARD = {
    "pr": {"create", "edit", "comment", "review", "merge", "close", "reopen"},
    "issue": {"create", "edit", "comment", "close", "reopen", "develop"},
    "release": {"create", "edit", "upload"},
    "gist": {"create", "edit"},
    "repo": {"create", "edit"},
    "label": {"create", "edit"},
    "workflow": {"run"},
    "discussion": {"create", "edit", "comment"},
    "api": None,
}
GH_FILE_FLAGS = {"--body-file", "-F", "--notes-file", "--input", "--file", "-f"}
GIT_OPTS_WITH_ARG = {"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--exec-path", "--config-env"}
COMMIT_OPTS_WITH_ARG = {"-m", "--message", "-F", "--file", "-C", "--reuse-message", "-c", "--reedit-message",
                        "-t", "--template", "--author", "--date", "--fixup", "--squash", "--trailer",
                        "--cleanup", "--pathspec-from-file", "-u", "--untracked-files"}
PUSH_OPTS_WITH_ARG = {"--repo", "--receive-pack", "--exec", "-o", "--push-option", "--force-with-lease"}


def parse_command(cmd, cwd):
    """Return (actions, ack). actions: list of dicts describing outward operations."""
    actions = []
    ack = False
    cur = cwd
    staged_hint = False  # a git add/rm/mv earlier in the same command
    prior_other = []     # earlier segments that may change files before git/gh runs
    for seg in split_segments(cmd):
        argv = tokens(seg)
        while argv and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", argv[0]):
            if argv[0] in ("PRIVACY_ACK=1", "PRIVACY_ACK=yes"):
                ack = True
            argv = argv[1:]
        while argv and argv[0] in ("command", "exec", "env", "nohup", "time", "builtin", "do", "then", "else",
                                   "elif", "if", "while", "until", "{", "}", "!", "sudo"):
            argv = argv[1:]
        if not argv:
            continue
        prog = os.path.basename(argv[0])
        if prog == "eval" and len(argv) > 1:
            sub, sub_ack = parse_command(" ".join(argv[1:]), cur)
            for a in sub:
                a["after_other"] = a.get("after_other") or bool(prior_other)
            actions.extend(sub)
            ack = ack or sub_ack
            prior_other.append(seg)
            continue
        if prog in ("cd", "pushd", "popd", "true", ":"):
            if prog in ("cd", "pushd"):
                target = argv[1] if len(argv) > 1 else HOME
                cur = expand_path(target, cur)
            continue
        if prog == "git":
            act = parse_git(argv[1:], cur, seg, staged_hint)
            if act is None:
                sub = git_subcommand(argv[1:])
                if sub not in SAFE_GIT_BEFORE_PUBLISH:
                    prior_other.append(seg)
                continue
            if act.get("staging"):
                staged_hint = True
                continue
            act["after_other"] = bool(prior_other)
            actions.append(act)
        elif prog == "gh":
            act = parse_gh(argv[1:], cur, seg)
            if act:
                act["after_other"] = bool(prior_other)
                actions.append(act)
            elif not re.match(r"^(auth|pr (view|list|status|diff|checks)|issue (view|list|status)|run|repo view)",
                              " ".join(argv[1:3])):
                prior_other.append(seg)
        elif prog in ("bash", "sh", "zsh") and "-c" in argv:
            i = argv.index("-c")
            if i + 1 < len(argv):
                sub, sub_ack = parse_command(argv[i + 1], cur)
                for a in sub:
                    a["after_other"] = a.get("after_other") or bool(prior_other)
                actions.extend(sub)
                ack = ack or sub_ack
            prior_other.append(seg)
        elif prog == "xargs" and re.search(r"\b(git|gh)\b", seg):
            actions.append({"type": "opaque", "repo": cur, "seg": seg})
        else:
            prior_other.append(seg)
    return actions, ack


SAFE_GIT_BEFORE_PUBLISH = {"status", "log", "diff", "show", "rev-parse", "fetch", "remote", "branch",
                           "ls-files", "rev-list", "describe", "shortlog", "blame", "grep", "show-ref"}
# git/gh in a command position (start, after ; & | ( $( ` or a shell keyword), followed by a publish verb
OUTWARD_HINT = re.compile(r"(?:^|[;&|(`\n]|\$\(|\b(?:do|then|else|eval|exec|xargs)\s+[\"']?)\s*(?:\S*/)?"
                          r"(?:git\b[^;&|\n]*\b(?:push|commit|send-email)\b|gh\s+api\b|gh\s+(?:pr|issue|release|gist|"
                          r"repo|label|workflow|discussion)\s+(?:create|edit|comment|review|merge|close|reopen|"
                          r"upload|run|develop)\b)")


def strip_heredoc_bodies(cmd):
    out, skip_until = [], None
    for line in cmd.split("\n"):
        if skip_until is not None:
            if line.strip() == skip_until:
                skip_until = None
            continue
        out.append(line)
        m = re.search(r"<<-?\s*(['\"]?)([A-Za-z_]\w*)\1", line)
        if m:
            skip_until = m.group(2)
    # single-quoted text is literal data, never executed by the shell
    return re.sub(r"'[^']*'", "''", "\n".join(out))


def git_subcommand(args):
    i = 0
    while i < len(args):
        if args[i] in GIT_OPTS_WITH_ARG:
            i += 2
            continue
        if args[i].startswith("-"):
            i += 1
            continue
        return args[i]
    return ""


def parse_git(args, cwd, seg, staged_hint):
    repo = cwd
    i = 0
    while i < len(args):
        a = args[i]
        if a == "-C" and i + 1 < len(args):
            repo = expand_path(args[i + 1], repo)
            i += 2
            continue
        if a in GIT_OPTS_WITH_ARG and i + 1 < len(args):
            i += 2
            continue
        if a.startswith("-"):
            i += 1
            continue
        break
    if i >= len(args):
        return None
    sub, rest = args[i], args[i + 1:]
    if sub in ("add", "rm", "mv", "stage"):
        return {"staging": True}
    if sub == "commit":
        wt = staged_hint
        files = []
        j = 0
        while j < len(rest):
            a = rest[j]
            if a == "--":
                if rest[j + 1:]:
                    wt = True
                break
            if a in ("-a", "--all", "-i", "--include", "-o", "--only"):
                wt = True
            elif re.match(r"^-[a-zA-Z]+$", a) and "a" in a[1:] and not a.startswith("-m"):
                wt = True
            if a in ("-F", "--file") and j + 1 < len(rest):
                files.append(rest[j + 1])
            if a.startswith("--file="):
                files.append(a.split("=", 1)[1])
            if a in COMMIT_OPTS_WITH_ARG:
                j += 2
                continue
            if re.match(r"^-[a-zA-Z]*[mFCct]$", a) and len(a) > 2:
                j += 2
                continue
            if not a.startswith("-"):
                wt = True  # pathspec
            j += 1
        return {"type": "commit", "repo": repo, "wt": wt, "seg": seg, "files": files,
                "no_verify": "--no-verify" in rest or "-n" in rest}
    if sub == "push":
        pos = []
        flags = set()
        j = 0
        while j < len(rest):
            a = rest[j]
            if a in PUSH_OPTS_WITH_ARG and j + 1 < len(rest) and "=" not in a:
                j += 2
                continue
            if a.startswith("-"):
                flags.add(a.split("=")[0])
            else:
                pos.append(a)
            j += 1
        return {"type": "push", "repo": repo, "remote": pos[0] if pos else None, "refspecs": pos[1:],
                "flags": flags, "seg": seg, "no_verify": "--no-verify" in flags}
    if sub in ("send-email", "request-pull"):
        return {"type": "text", "repo": repo, "seg": seg, "files": []}
    return None


def parse_gh(args, cwd, seg):
    if not args:
        return None
    group = args[0]
    if group not in GH_OUTWARD:
        return None
    verbs = GH_OUTWARD[group]
    verb = args[1] if len(args) > 1 else ""
    if verbs is not None and verb not in verbs:
        return None
    rest = args[1:] if verbs is None else args[2:]
    files, stdin_body = [], False
    j = 0
    while j < len(rest):
        a = rest[j]
        name, eq, val = a.partition("=")
        if name in GH_FILE_FLAGS:
            v = val if eq else (rest[j + 1] if j + 1 < len(rest) else "")
            if group == "api" and name in ("-F", "-f", "--field", "--raw-field"):
                if "=@" in v:
                    files.append(v.split("=@", 1)[1])
            elif v == "-":
                stdin_body = True
            elif v:
                files.append(v)
            j += 1 if eq else 2
            continue
        if not a.startswith("-"):
            p = expand_path(a, cwd)
            if p and os.path.isfile(p):
                files.append(a)
        j += 1
    author_email = None
    for j, a in enumerate(rest):
        if a == "--author-email" and j + 1 < len(rest):
            author_email = rest[j + 1]
        elif a.startswith("--author-email="):
            author_email = a.split("=", 1)[1]
    push_like = (group == "pr" and verb == "create") or (group == "repo" and verb == "create" and "--push" in rest)
    return {"type": "gh", "group": group, "verb": verb, "repo": cwd, "seg": seg, "files": files,
            "stdin_body": stdin_body, "push_like": push_like, "push_all": group == "repo",
            "merge": group == "pr" and verb == "merge", "author_email": author_email}


def command_text_for_scan(seg, files, cwd):
    """The command text minus file-path arguments (their content is scanned separately)."""
    text = seg
    for f in sorted(set(files), key=len, reverse=True):
        text = text.replace(f, "<file>")
    # drop -C/cd paths and absolute paths that exist on disk
    for tok in tokens(seg):
        if tok.startswith(("/", "~")) and len(tok) > 1:
            p = expand_path(tok, cwd)
            if p and os.path.exists(p):
                text = text.replace(tok, "<path>")
    return text


def scan_file_arg(path, cwd, ident, allow, F, reviewed, label):
    p = expand_path(path, cwd)
    if not p or not os.path.isfile(p):
        F.add(REVIEW, "referenced file could not be read", label, path)
        return
    check_path(os.path.basename(p), label + " " + os.path.basename(p), ident, allow, F)
    try:
        if os.path.getsize(p) > MAX_FILE_BYTES:
            F.add(REVIEW, "referenced file too large to scan", label, os.path.basename(p))
            return
        with open(p, "rb") as f:
            data = f.read()
    except OSError:
        return
    if is_binary_bytes(data):
        rc, blob, _ = run(["git", "hash-object", "--", p])
        note_binary(os.path.basename(p), blob.strip() if rc == 0 else None, label + " " + os.path.basename(p), F, reviewed)
    else:
        scan_text(data.decode("utf-8", "replace"), label + " " + os.path.basename(p), ident, allow, F)


def repo_root(path):
    if not path or not os.path.isdir(path):
        return None
    rc, out, _ = run(["git", "-C", path, "rev-parse", "--show-toplevel"], timeout=10)
    return out.strip() if rc == 0 and out.strip() else None


def push_targets(act, repo):
    flags, remote, refspecs = act["flags"], act["remote"], act["refspecs"]
    rc, out, _ = git(repo, "remote")
    remotes = set(out.split())
    if remote and remote not in remotes:
        remote_url = remote
        remote = None
    else:
        remote = remote or ("origin" if "origin" in remotes else (sorted(remotes)[0] if remotes else None))
        remote_url = git(repo, "remote", "get-url", remote)[1].strip() if remote else ""
    revs = []
    if flags & {"--all", "--branches", "--mirror"}:
        revs.append("--branches")
    if flags & {"--tags", "--mirror", "--follow-tags"}:
        revs.append("--tags")
    if "--delete" in flags or "-d" in flags:
        return [], remote, remote_url
    for rs in refspecs:
        src = rs.lstrip("+").split(":", 1)[0]
        if src:
            revs.append(src)
    if not revs:
        revs.append("HEAD")
    return revs, remote, remote_url


# --------------------------------------------------------------------------
# main analysis
# --------------------------------------------------------------------------

def analyse_bash(cmd, cwd, F):
    actions, ack = parse_command(cmd, cwd)
    outward_text = bool(OUTWARD_HINT.search(strip_heredoc_bodies(cmd)))
    if not actions and not outward_text:
        return False, ack
    ident = detect_identity()
    allow = load_allowlist()
    reviewed = reviewed_blobs()
    all_files = [f for a in actions for f in a.get("files", [])]
    scan_text(command_text_for_scan(cmd, all_files, cwd), "command text", ident, allow, F)
    if not actions:
        F.add(REVIEW, "looks like a git/gh publish command the guard could not parse", "command", cmd[:80],
              "run git/gh as a plain command (cd <path> && git push ...), not inside loops, $(...), eval or functions")
        return True, ack
    for act in actions:
        if act.get("after_other") and act["type"] in ("commit", "push", "gh", "text"):
            F.add(REVIEW, "publish step chained after commands that may change files (the guard sees the state "
                          "before the whole command runs)", "command", act["seg"][:60],
                  "run the edits first, then commit/push/gh in a separate command")
        t = act["type"]
        if t == "opaque":
            F.add(REVIEW, "git/gh run through xargs cannot be inspected", "command", act["seg"][:80],
                  "run git/gh directly so the privacy guard can see it")
            continue
        root = repo_root(act.get("repo"))
        files = act.get("files", [])
        for f in files:
            scan_file_arg(f, act.get("repo"), ident, allow, F, reviewed, "file")
        if act.get("no_verify"):
            F.add(REVIEW, "--no-verify skips the repository's own git hooks", "command", "--no-verify")
        if t == "commit":
            if not root:
                F.add(REVIEW, "could not resolve the repository for git commit", "command", str(act.get("repo")),
                      "use 'cd <literal path> && git ...' or git -C <literal path>")
                continue
            scan_commit_cmd(root, act["wt"], ident, allow, F, reviewed)
        elif t == "push":
            if not root:
                F.add(REVIEW, "could not resolve the repository for git push", "command", str(act.get("repo")),
                      "use 'cd <literal path> && git push' or git -C <literal path> push")
                continue
            revs, remote, url = push_targets(act, root)
            if not revs:
                continue
            exclude = ["--remotes=%s" % remote] if remote else ["--remotes"]
            rc, branch, _ = git(root, "rev-parse", "--abbrev-ref", "HEAD")
            scan_line(branch.strip(), "branch name", ident, allow, F)
            scan_revs(root, revs, exclude, ident, allow, F, reviewed,
                      remote_is_github=("github.com" in url) or github_remote(root, remote))
        elif t == "gh":
            if act.get("stdin_body"):
                F.add(REVIEW, "body read from stdin cannot be scanned", "command", act["seg"][:80],
                      "write the body to a file and use --body-file <file>")
            if act.get("merge"):
                ae = act.get("author_email") or ""
                if not is_noreply(ae):
                    noreply = git(root, "config", "user.email")[1].strip() if root else ""
                    F.add(BLOCK, "gh pr merge without a noreply --author-email: GitHub would author the merge "
                                 "commit with the account's default (possibly personal) e-mail", "command",
                          ae or "(no --author-email)", "add --author-email %s" % (noreply or "<id>+<login>@users.noreply.github.com"))
            if act.get("push_like") and root:
                revs = ["--branches"] if act.get("push_all") else ["HEAD"]
                scan_revs(root, revs, ["--remotes"], ident, allow, F, reviewed, remote_is_github=True)
    return True, ack


def analyse_mcp(tool, tool_input, F):
    short = tool.split("__")[-1]
    if re.match(r"^(get|list|search|read|download|fork|star|unstar|whoami)", short):
        return False
    ident = detect_identity()
    allow = load_allowlist()

    def walk(obj, path):
        if isinstance(obj, str):
            if len(obj) > 200 and re.fullmatch(r"[A-Za-z0-9+/=\s]+", obj):
                F.add(REVIEW, "base64/binary payload cannot be checked automatically", path, "%d chars" % len(obj))
            else:
                scan_text(obj, path, ident, allow, F)
        elif isinstance(obj, dict):
            for k, v in obj.items():
                if k in ("path", "filename", "file_path") and isinstance(v, str):
                    check_path(v, "%s.%s" % (path, k), ident, allow, F)
                walk(v, "%s.%s" % (path, k))
        elif isinstance(obj, list):
            for i, v in enumerate(obj):
                walk(v, "%s[%d]" % (path, i))

    walk(tool_input, short)
    return True


def render(F, ack_possible):
    blocks = [i for i in F.items if i["level"] == BLOCK]
    reviews = [i for i in F.items if i["level"] == REVIEW]
    out = ["PRIVACY GUARD stopped this outward action: %d BLOCK, %d REVIEW finding(s)." % (len(blocks), len(reviews))]
    for i in (blocks + reviews)[:MAX_REPORT]:
        line = "- [%s] %s | %s | %s" % (i["level"], i["kind"], i["where"], i["value"])
        if i["hint"]:
            line += "  -> " + i["hint"]
        out.append(line)
    if len(F.items) > MAX_REPORT:
        out.append("... and %d more." % (len(F.items) - MAX_REPORT))
    out.append("")
    out.append("What to do (see ~/.claude/CLAUDE.md, 'Privacy check before anything goes to GitHub'):")
    out.append("1. Do not retry the same command. Show these findings to the user.")
    out.append("2. Replace real values with placeholders (RFC 5737 IPs, AS64496-64511, 00:00:5e:00:53:xx, "
               "user@example.com, /Users/<user>); amend or rewrite unpushed commits that contain them.")
    out.append("3. Images/binaries: view each one; if it is clean, run the ack-image command shown.")
    if ack_possible:
        out.append("4. Only if the user explicitly says a REVIEW finding is fine: add a synthetic value to "
                   "~/.claude/privacy/allowlist.txt (with their yes), or re-run the command prefixed with "
                   "PRIVACY_ACK=1 so the user confirms it in a permission dialog.")
    else:
        out.append("4. BLOCK findings cannot be acknowledged here. Fix them; if the user really wants to publish, "
                   "they run the command themselves in their own terminal.")
    return "\n".join(out)


def emit(decision, reason):
    print(json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse",
                                             "permissionDecision": decision,
                                             "permissionDecisionReason": reason}}))


FAST_PATH = re.compile(r"\b(git|gh)\b")


def directly_invoked(cmd):
    """True if some simple command starts with a bare git/gh (what the `if` filters match)."""
    for seg in split_segments(cmd):
        argv = tokens(seg)
        while argv and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", argv[0]):
            argv = argv[1:]
        if argv and argv[0] in ("git", "gh"):
            return True
    return False


def hook_main(wrapped_only=False):
    raw = sys.stdin.read()
    try:
        data = json.loads(raw)
    except ValueError:
        if re.search(r"\b(git\s+push|git\s+commit|gh\s+(pr|issue|release|gist|api|repo))\b", raw):
            emit("deny", "PRIVACY GUARD could not parse the hook input; outward command not verified.")
        return 0
    tool = data.get("tool_name", "")
    tool_input = data.get("tool_input") or {}
    cwd = data.get("cwd") or os.getcwd()
    F = Findings()
    outward = False
    ack = False
    try:
        if tool == "Bash":
            cmd = tool_input.get("command", "") or ""
            if not FAST_PATH.search(cmd):
                return 0
            outward, ack = analyse_bash(cmd, cwd, F)
        elif tool.startswith("mcp__") and "github" in tool.lower() and not wrapped_only:
            outward = analyse_mcp(tool, tool_input, F)
        else:
            return 0
    except Exception as e:  # never wedge unrelated commands; never pass outward ones silently
        if outward or tool != "Bash" or re.search(r"\b(push|commit|pr|issue|release|gist|api)\b",
                                                  str(tool_input.get("command", ""))):
            emit("deny", "PRIVACY GUARD internal error (%s: %s). The outward action was not verified. "
                         "Tell the user; they can run it themselves after checking." % (type(e).__name__, e))
        return 0
    if not F.items:
        return 0
    if ack and not F.has_block:
        reasons = ["%s: %s" % (i["kind"], i["value"]) for i in F.items[:8]]
        emit("ask", "Privacy guard: REVIEW findings acknowledged by PRIVACY_ACK=1. Publish anyway? "
                    + "; ".join(reasons) + (" ..." if len(F.items) > 8 else ""))
        return 0
    emit("deny", render(F, ack_possible=not F.has_block))
    return 0


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------

def is_image_finding(item):
    return item["kind"].startswith("unreviewed ")


def is_noreply(email, domains=("users.noreply.github.com",)):
    """True if the e-mail's domain is exactly one of `domains` (not merely ends with it)."""
    local, at, domain = email.strip().lower().rpartition("@")
    return bool(local and at) and domain in domains


def mask(value):
    v = str(value)
    return v if len(v) <= 4 else v[:3] + "..." + "(%d chars)" % len(v)


def commit_exists(repo, oid):
    return git(repo, "cat-file", "-e", oid + "^{commit}")[0] == 0


def pre_push(remote, url, stdin_text):
    """git pre-push hook: scan every commit about to be pushed."""
    repo = repo_root(os.getcwd())
    if not repo:
        print("privacy guard: not inside a git repository", file=sys.stderr)
        return 1
    F = Findings()
    ident, allow, reviewed = detect_identity(), load_allowlist(repo), reviewed_blobs()
    is_github = "github.com" in (url or "")
    n = 0
    for line in stdin_text.splitlines():
        parts = line.split()
        if len(parts) != 4:
            continue
        local_ref, local_oid, remote_ref, remote_oid = parts
        if set(local_oid) == {"0"}:
            continue  # branch deletion
        scan_line(remote_ref, "remote ref name", ident, allow, F)
        exclude = ["--remotes=%s" % remote] if remote and remote != url else ["--remotes"]
        if set(remote_oid) != {"0"} and commit_exists(repo, remote_oid):
            exclude.append(remote_oid)
        n += scan_revs(repo, [local_oid], exclude, ident, allow, F, reviewed, remote_is_github=is_github)
    if not F.items:
        return 0
    ack = os.environ.get("PRIVACY_ACK") in ("1", "yes")
    for i in F.items:
        print("[%s] %s | %s | %s%s" % (i["level"], i["kind"], i["where"], i["value"],
                                        ("  -> " + i["hint"]) if i["hint"] else ""), file=sys.stderr)
    if ack and not F.has_block:
        print("privacy guard: %d REVIEW finding(s) acknowledged with PRIVACY_ACK=1; pushing." % len(F.items),
              file=sys.stderr)
        return 0
    print("\nprivacy guard: push stopped (%d commit(s) scanned). Replace real values with placeholders "
          "(see ADR 007). For REVIEW findings that are synthetic, add them to .privacy-allowlist or push "
          "again with PRIVACY_ACK=1. BLOCK findings must be fixed." % n, file=sys.stderr)
    return 1


def ci(base, head):
    """CI: scan the commits in <head> that are not in <base>; print GitHub annotations."""
    repo = repo_root(os.getcwd())
    F = Findings()
    ident, allow, reviewed = detect_identity(), load_allowlist(repo), reviewed_blobs()
    revs, exclude = [head], []
    if base and set(base) != {"0"} and commit_exists(repo, base):
        exclude = [base]
    else:
        revs.append("--max-count=100")
    n = scan_revs(repo, revs, exclude, ident, allow, F, reviewed, remote_is_github=True)
    errors = 0
    for i in F.items:
        msg = "%s | %s | %s" % (i["kind"], i["where"], mask(i["value"]))
        if i["hint"] and not is_image_finding(i):
            msg += " -> " + i["hint"]
        if is_image_finding(i):
            print("::warning title=Privacy guard::image to review by eye: %s" % i["where"])
        else:
            errors += 1
            print("::error title=Privacy guard (%s)::%s" % (i["level"], msg))
    print("privacy guard: %d commit(s) scanned, %d error(s), %d image(s) to review"
          % (n, errors, len(F.items) - errors))
    return 1 if errors else 0


def cli(argv):
    cmd = argv[1]
    if cmd == "pre-push":
        return pre_push(argv[2] if len(argv) > 2 else None, argv[3] if len(argv) > 3 else None,
                        sys.stdin.read())
    if cmd == "ci":
        return ci(argv[2] if len(argv) > 2 else "", argv[3] if len(argv) > 3 else "HEAD")
    if cmd == "ack-image":
        os.makedirs(CONF_DIR, exist_ok=True)
        lines = []
        for a in argv[2:]:
            if re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", a):
                blob, label = a, "(blob)"
            else:
                rc, out, err = run(["git", "hash-object", "--", a])
                if rc != 0:
                    print("cannot hash %s: %s" % (a, err.strip()), file=sys.stderr)
                    return 1
                blob, label = out.strip(), os.path.basename(a)
            lines.append("%s %s reviewed %s\n" % (blob, label, time.strftime("%Y-%m-%d")))
        with open(REVIEWED, "a", encoding="utf-8") as f:
            f.writelines(lines)
        print("acknowledged %d file(s)" % len(lines))
        return 0
    if cmd == "identity-summary":
        ident = detect_identity()
        for k in sorted(ident):
            print("%-10s %d" % (k, len(ident[k])))
        return 0
    F = Findings()
    ident, allow, reviewed = detect_identity(), load_allowlist(), reviewed_blobs()
    if cmd == "scan-text":
        scan_text(sys.stdin.read(), "stdin", ident, allow, F)
    elif cmd == "scan-repo":
        repo = argv[2]
        allow = load_allowlist(repo)
        revs = argv[3:] or ["--all"]
        n = scan_revs(repo, revs, [], ident, allow, F, reviewed, remote_is_github=github_remote(repo))
        print("scanned %d commit(s)" % n)
    else:
        print(__doc__)
        return 2
    for i in F.items:
        print("[%s] %s | %s | %s%s" % (i["level"], i["kind"], i["where"], i["value"],
                                        ("  -> " + i["hint"]) if i["hint"] else ""))
    print("%d finding(s)" % len(F.items))
    return 1 if F.items else 0


if __name__ == "__main__":
    wrapped = len(sys.argv) > 1 and sys.argv[1] == "--wrapped-only"
    if len(sys.argv) > 1 and not wrapped:
        sys.exit(cli(sys.argv))
    try:
        sys.exit(hook_main(wrapped_only=wrapped))
    except Exception as e:  # last resort: never wedge unrelated commands
        print("privacy-guard crashed: %s" % e, file=sys.stderr)
        sys.exit(0)
