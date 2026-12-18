#!/usr/bin/env bash
# Lagtrail fault lab (DESIGN §16, ADR 012): network namespaces that model
# "computer – router – ISP – internet" on Linux, and fault scenarios applied on top.
#
# Needs root, iproute2 (ip, tc), nftables, conntrack, python3, openssl and util-linux (setpriv).
# Every address is from a documentation range or the synthetic LAN placeholder in
# .privacy-allowlist. The namespaces have no link to the machine's own network.
#
# Usage: see `lab.sh help` and lab/README.md.

# shellcheck source-path=SCRIPTDIR
set -euo pipefail

LAB_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
STATE_DIR=${LAGTRAIL_LAB_STATE:-/run/lagtrail-lab}
SERVERS=$LAB_DIR/servers/labsrv.py
# A throwaway certificate authority, made at `up` and removed at `down` (ADR 026): the lab's
# DNS over TLS, HTTPS and QUIC servers use a certificate it signs, and programs run with
# `run-host` trust it (SSL_CERT_FILE).
TLS_DIR=$STATE_DIR/tls

NS_HOST=mnd-host
NS_ROUTER=mnd-router
NS_ISP=mnd-isp
NS_INET=mnd-inet
ALL_NS=("$NS_HOST" "$NS_ROUTER" "$NS_ISP" "$NS_INET")

# Links (namespace:interface pairs):
#   host eth0  <-> router lan0   LAN            192.168.50.0/24   2001:db8:50::/64
#   router wan0 <-> isp cpe0     access link    198.51.100.0/24   2001:db8:1::/64
#   isp up0    <-> inet isp0     upstream       203.0.113.0/24    2001:db8:2::/64
#   inet srv0 (dummy)            services       192.0.2.0/24      2001:db8:f::/64
# shellcheck disable=SC2034 # the scenario files use these
{
  HOST4=192.168.50.10 ROUTER_LAN4=192.168.50.1
  ROUTER_WAN4=198.51.100.2 ISP_CPE4=198.51.100.1
  ISP_UP4=203.0.113.1 INET4=203.0.113.2
  WEB4=192.0.2.10 RESOLVER4=192.0.2.53
  HOST6=2001:db8:50::10 ROUTER_LAN6=2001:db8:50::1
  ROUTER_WAN6=2001:db8:1::2 ISP_CPE6=2001:db8:1::1
  ISP_UP6=2001:db8:2::1 INET6=2001:db8:2::2
  WEB6=2001:db8:f::10 RESOLVER6=2001:db8:f::53
}

# Bounded waits (definition of done: nothing waits forever).
READY_TIMEOUT_S=10

die() {
  echo "lab.sh: $*" >&2
  exit 1
}

need_root() {
  [[ $(id -u) -eq 0 ]] || die "run as root (sudo)"
}

ns() {
  local node=$1
  shift
  case $node in
  host) ip netns exec "$NS_HOST" "$@" ;;
  router) ip netns exec "$NS_ROUTER" "$@" ;;
  isp) ip netns exec "$NS_ISP" "$@" ;;
  inet) ip netns exec "$NS_INET" "$@" ;;
  *) die "unknown node '$node' (host, router, isp, inet)" ;;
  esac
}

ns_name() {
  case $1 in
  host) echo "$NS_HOST" ;;
  router) echo "$NS_ROUTER" ;;
  isp) echo "$NS_ISP" ;;
  inet) echo "$NS_INET" ;;
  *) die "unknown node '$1' (host, router, isp, inet)" ;;
  esac
}

lab_is_up() {
  ip netns list | grep -qw "$NS_INET"
}

# --- option parsing helpers for the scenarios -------------------------------------------

need_uint() { # name value [min] [max]
  local name=$1 value=$2 min=${3:-0} max=${4:-4294967295}
  [[ $value =~ ^[0-9]+$ ]] || die "$name needs a whole number, got '$value'"
  ((value >= min && value <= max)) || die "$name must be between $min and $max, got $value"
  echo "$value"
}

need_percent() { # name value: 0-100, decimals allowed
  local name=$1 value=$2
  [[ $value =~ ^[0-9]+(\.[0-9]+)?$ ]] || die "$name needs a percentage, got '$value'"
  awk -v v="$value" 'BEGIN { exit !(v >= 0 && v <= 100) }' || die "$name must be 0-100, got $value"
  echo "$value"
}

need_direction() { # name value
  case $2 in
  up | down | both) echo "$2" ;;
  *) die "$1 must be up, down or both, got '$2'" ;;
  esac
}

# replace_resolver <labsrv dns options...>: the computer's resolver (RESOLVER4/6) answers with
# another behaviour (slow, rewriting NXDOMAIN, not validating). A scenario resolver listens on
# port 5353 of the same addresses, and the internet forwards UDP and TCP port 53 to it. DNS
# from the internet's own servers is local traffic and is not redirected.
replace_resolver() {
  start_server inet scenario-dns4 dns --listen "$RESOLVER4" --port 5353 --identity "$RESOLVER4" "$@"
  start_server inet scenario-dns6 dns --listen "$RESOLVER6" --port 5353 --identity "$RESOLVER4" "$@"
  ns inet nft -f - <<NFT
table ip mnd_scen_dns {
  counter dns_replaced { }
  chain prerouting {
    type nat hook prerouting priority dstnat; policy accept;
    ip daddr $RESOLVER4 meta l4proto { udp, tcp } th dport 53 counter name dns_replaced dnat to $RESOLVER4:5353
  }
}
table ip6 mnd_scen_dns6 {
  chain prerouting {
    type nat hook prerouting priority dstnat; policy accept;
    ip6 daddr $RESOLVER6 meta l4proto { udp, tcp } th dport 53 dnat to [$RESOLVER6]:5353
  }
}
NFT
}

# --- servers -----------------------------------------------------------------------------

# start_server <node> <id> <labsrv arguments...>: starts labsrv.py in a namespace and waits
# until it has bound its sockets.
start_server() {
  local node=$1 id=$2
  shift 2
  local ready=$STATE_DIR/$id.ready
  rm -f "$ready"
  ns "$node" python3 -u "$SERVERS" "$@" --ready "$ready" >"$STATE_DIR/$id.log" 2>&1 &
  echo $! >"$STATE_DIR/$id.pid"
  local deadline=$((SECONDS + READY_TIMEOUT_S))
  until [[ -e $ready ]]; do
    if ! kill -0 "$(cat "$STATE_DIR/$id.pid")" 2>/dev/null; then
      cat "$STATE_DIR/$id.log" >&2
      die "server '$id' exited during start-up"
    fi
    ((SECONDS < deadline)) || die "server '$id' not ready within ${READY_TIMEOUT_S}s"
    sleep 0.05
  done
}

# start_program <node> <id> <program> <arguments...>: as start_server, for a program that
# takes --ready <file> itself (the lab's DNS over QUIC server, a Rust binary).
start_program() {
  local node=$1 id=$2 program=$3
  shift 3
  local ready=$STATE_DIR/$id.ready
  rm -f "$ready"
  ns "$node" "$program" "$@" --ready "$ready" >"$STATE_DIR/$id.log" 2>&1 &
  echo $! >"$STATE_DIR/$id.pid"
  local deadline=$((SECONDS + READY_TIMEOUT_S))
  until [[ -e $ready ]]; do
    if ! kill -0 "$(cat "$STATE_DIR/$id.pid")" 2>/dev/null; then
      cat "$STATE_DIR/$id.log" >&2
      die "server '$id' exited during start-up"
    fi
    ((SECONDS < deadline)) || die "server '$id' not ready within ${READY_TIMEOUT_S}s"
    sleep 0.05
  done
}

stop_server() { # id
  local pidfile=$STATE_DIR/$1.pid
  [[ -e $pidfile ]] || return 0
  kill "$(cat "$pidfile")" 2>/dev/null || true
  rm -f "$pidfile" "$STATE_DIR/$1.ready"
}

# --- topology ----------------------------------------------------------------------------

veth() { # node_a if_a node_b if_b
  # Created inside node_a, so the names cannot clash with the machine's own interfaces.
  ns "$1" ip link add "$2" type veth peer name "$4" netns "$(ns_name "$3")"
  ns "$1" ip link set "$2" up
  ns "$3" ip link set "$4" up
}

addr() { # node if address/prefix...
  local node=$1 dev=$2
  shift 2
  local a
  for a in "$@"; do
    if [[ $a == *:* ]]; then
      ns "$node" ip -6 addr add "$a" dev "$dev" nodad
    else
      ns "$node" ip addr add "$a" dev "$dev"
    fi
  done
}

sysctl_set() { # node key=value...
  local node=$1
  shift
  ns "$node" sysctl -q -w "$@" >/dev/null
}

# The CA and a server certificate for the resolvers' addresses and dns.lab.example (two days,
# ECDSA P-256). Nothing here leaves the state directory.
make_certs() {
  mkdir -p "$TLS_DIR"
  (
    cd "$TLS_DIR"
    umask 077
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 \
      -subj "/CN=Lagtrail lab CA" -keyout ca.key -out ca.pem \
      -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign \
      2>/dev/null
    openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
      -subj "/CN=dns.lab.example" -keyout server.key -out server.csr 2>/dev/null
    printf '%s\n' \
      "basicConstraints=critical,CA:FALSE" \
      "keyUsage=critical,digitalSignature" \
      "extendedKeyUsage=serverAuth" \
      "subjectAltName=DNS:dns.lab.example,DNS:www.lab.example,IP:$RESOLVER4,IP:$RESOLVER6,IP:$WEB4,IP:$WEB6" \
      >server.ext
    openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 2 \
      -extfile server.ext -out server.pem 2>/dev/null
    chmod 644 ca.pem server.pem
  )
}

cmd_up() {
  need_root
  local doq=
  while [[ $# -gt 0 ]]; do
    case $1 in
    --doq)
      doq=${2:?--doq needs the path of the lab-doq binary}
      shift 2
      ;;
    *) die "up: unknown option '$1'" ;;
    esac
  done
  cmd_down
  mkdir -p "$STATE_DIR"
  make_certs
  local n
  for n in "${ALL_NS[@]}"; do
    ip netns add "$n"
    ip netns exec "$n" ip link set lo up
    # IPv6 on (a new namespace may inherit it off), without duplicate address detection, so
    # it works as soon as the links are up.
    ip netns exec "$n" sysctl -q -w net.ipv6.conf.all.disable_ipv6=0 net.ipv6.conf.default.disable_ipv6=0 \
      net.ipv6.conf.all.accept_dad=0 net.ipv6.conf.default.accept_dad=0 >/dev/null
  done

  veth host eth0 router lan0
  veth router wan0 isp cpe0
  veth isp up0 inet isp0
  ns inet ip link add srv0 type dummy
  ns inet ip link set srv0 up

  addr host eth0 "$HOST4/24" "$HOST6/64"
  addr router lan0 "$ROUTER_LAN4/24" "$ROUTER_LAN6/64"
  addr router wan0 "$ROUTER_WAN4/24" "$ROUTER_WAN6/64"
  addr isp cpe0 "$ISP_CPE4/24" "$ISP_CPE6/64"
  addr isp up0 "$ISP_UP4/24" "$ISP_UP6/64"
  addr inet isp0 "$INET4/24" "$INET6/64"
  addr inet srv0 "$WEB4/32" "$RESOLVER4/32" "$WEB6/128" "$RESOLVER6/128"

  ns host ip route add default via "$ROUTER_LAN4"
  ns host ip -6 route add default via "$ROUTER_LAN6"
  ns router ip route add default via "$ISP_CPE4"
  ns router ip -6 route add default via "$ISP_CPE6"
  ns isp ip route add default via "$INET4"
  ns isp ip -6 route add default via "$INET6"
  ns isp ip -6 route add 2001:db8:50::/64 via "$ROUTER_WAN6"
  # The ISP has no route to the private LAN: the router masquerades it (below).
  ns inet ip route add default via "$ISP_UP4"
  ns inet ip -6 route add default via "$ISP_UP6"

  # Routers forward. Every node answers ICMP without the kernel's own rate limit, so that
  # only the icmp-ratelimit scenario limits ICMP (ADR 012). The computer may open ICMP
  # datagram ("ping") sockets as any user, as a desktop Linux does (ADR 004).
  for n in router isp; do
    sysctl_set "$n" net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
  done
  # Explicit, because a new namespace may inherit forwarding from the machine's (Docker
  # turns it on). The internet drops packets for addresses it does not have (SILENT4).
  for n in host inet; do
    sysctl_set "$n" net.ipv4.ip_forward=0 net.ipv6.conf.all.forwarding=0
  done
  for n in host router isp inet; do
    sysctl_set "$n" net.ipv4.icmp_ratelimit=0 net.ipv6.icmp.ratelimit=0
  done
  sysctl_set host "net.ipv4.ping_group_range=0 2147483647"

  ns router nft -f - <<EOF
  table ip mnd_base {
    chain postrouting {
      type nat hook postrouting priority srcnat; policy accept;
      oifname "wan0" masquerade
    }
  }
EOF

  # `ip netns exec mnd-host` shows this file as /etc/resolv.conf.
  mkdir -p "/etc/netns/$NS_HOST"
  printf 'nameserver %s\nnameserver %s\n' "$RESOLVER4" "$RESOLVER6" >"/etc/netns/$NS_HOST/resolv.conf"

  start_server inet inet inet --cert "$TLS_DIR/server.pem" --key "$TLS_DIR/server.key"
  if [[ -n $doq ]]; then
    [[ -x $doq ]] || die "up: $doq is not an executable"
    local a
    for a in "$WEB4" "$WEB6"; do
      start_program inet "doq-${a//[.:]/-}" "$doq" --listen "$a" \
        --cert "$TLS_DIR/server.pem" --key "$TLS_DIR/server.key"
      # The web server's HTTP/3 endpoint (the QUIC test, F6).
      start_program inet "h3-${a//[.:]/-}" "$doq" --listen "$a" --port 443 --alpn h3 \
        --cert "$TLS_DIR/server.pem" --key "$TLS_DIR/server.key"
    done
  fi
  wait_ipv6_ready
  echo "lab is up"
}

# Waits until no IPv6 address is tentative and the computer reaches the internet both ways.
wait_ipv6_ready() {
  local deadline=$((SECONDS + READY_TIMEOUT_S)) n busy
  while :; do
    busy=0
    for n in host router isp inet; do
      [[ -z $(ns "$n" ip -6 addr show tentative) ]] || busy=1
    done
    if ((busy == 0)) && ns host ping -q -c 1 -W 1 "$WEB4" >/dev/null 2>&1 &&
      ns host ping -q -c 1 -W 1 "$WEB6" >/dev/null 2>&1; then
      return 0
    fi
    ((SECONDS < deadline)) || die "the lab's paths did not come up within ${READY_TIMEOUT_S}s"
    sleep 0.1
  done
}

cmd_down() {
  need_root
  local n pids
  for n in "${ALL_NS[@]}"; do
    ip netns list | grep -qw "$n" || continue
    pids=$(ip netns pids "$n" || true)
    if [[ -n $pids ]]; then
      # shellcheck disable=SC2086 # one pid per word
      kill -9 $pids 2>/dev/null || true
    fi
    ip netns del "$n"
  done
  rm -rf "$STATE_DIR" "/etc/netns/$NS_HOST"
}

# --- scenarios ---------------------------------------------------------------------------

scenario_file() {
  [[ $1 =~ ^[a-z0-9-]+$ && -f $LAB_DIR/scenarios/$1.sh ]] || die "unknown scenario '$1' (lab.sh list)"
  echo "$LAB_DIR/scenarios/$1.sh"
}

cmd_reset() {
  need_root
  lab_is_up || die "the lab is not up (lab.sh up)"
  local n t f
  for f in "$STATE_DIR"/scenario-*.pid; do
    [[ -e $f ]] || continue
    f=${f##*/}
    stop_server "${f%.pid}"
  done
  for n in host router isp inet; do
    while read -r _ fam t _; do
      if [[ $t == mnd_scen* ]]; then
        ns "$n" nft delete table "$fam" "$t"
      fi
    done < <(ns "$n" nft list tables)
    # Best effort: a namespace that never tracked a connection has nothing to flush.
    ns "$n" conntrack -F >/dev/null 2>&1 || true
  done
  local link
  for link in host:eth0 router:lan0 router:wan0 isp:cpe0 isp:up0 inet:isp0; do
    n=${link%%:*}
    ns "$n" tc qdisc del dev "${link#*:}" root 2>/dev/null || true
    ns "$n" ip link set "${link#*:}" mtu 1500
  done
  for n in host router isp inet; do
    ns "$n" ip route flush cache
    ns "$n" ip -6 route flush cache
  done
  rm -f "$STATE_DIR/scenario"
}

cmd_apply() {
  need_root
  [[ $# -ge 1 ]] || die "usage: lab.sh apply <scenario> [options] (lab.sh list)"
  local name=$1
  shift
  local file
  file=$(scenario_file "$name")
  cmd_reset
  # shellcheck source=/dev/null
  source "$file"
  scenario_apply "$@"
  echo "$name $*" >"$STATE_DIR/scenario"
  echo "scenario $name applied"
}

cmd_list() {
  local f
  for f in "$LAB_DIR"/scenarios/*.sh; do
    (
      scenario_summary="?"
      # shellcheck source=/dev/null
      source "$f"
      printf '%-16s %s\n' "$(basename "$f" .sh)" "$scenario_summary"
    )
  done
}

cmd_usage() {
  local file
  file=$(scenario_file "${1-}")
  # shellcheck source=/dev/null
  source "$file"
  scenario_usage
}

# --- tools for tests ---------------------------------------------------------------------

# Runs a command in the computer's namespace, as the user who called sudo (an unprivileged
# app, ADR 004), or as root when called without sudo.
cmd_run_host() {
  need_root
  [[ ${1-} == -- ]] && shift
  [[ $# -ge 1 ]] || die "usage: lab.sh run-host [--] <command> [args]"
  # Trust the lab's certificate authority (and only it: the lab has no route to the internet).
  if [[ -e $TLS_DIR/ca.pem ]]; then
    export SSL_CERT_FILE=$TLS_DIR/ca.pem
  fi
  if [[ -n ${SUDO_UID-} && $SUDO_UID != 0 ]]; then
    exec ip netns exec "$NS_HOST" setpriv --reuid="$SUDO_UID" --regid="${SUDO_GID:?}" --init-groups -- "$@"
  fi
  exec ip netns exec "$NS_HOST" "$@"
}

# Prints the packet count of a named nftables counter (in any mnd_scen table of the node).
cmd_counter() {
  need_root
  [[ $# -eq 2 ]] || die "usage: lab.sh counter <node> <counter>"
  local node=$1 name=$2 fam t _x packets
  while read -r _x fam t _x; do
    [[ $t == mnd_scen* ]] || continue
    packets=$(ns "$node" nft list counter "$fam" "$t" "$name" 2>/dev/null |
      sed -n 's/.*packets \([0-9][0-9]*\).*/\1/p') || true
    if [[ -n $packets ]]; then
      echo "$packets"
      return 0
    fi
  done < <(ns "$node" nft list tables)
  die "no counter '$name' on $node"
}

cmd_status() {
  need_root
  lab_is_up || {
    echo "the lab is down"
    return 0
  }
  echo "scenario: $(cat "$STATE_DIR/scenario" 2>/dev/null || echo none)"
  local n
  for n in host router isp inet; do
    echo "=== $n"
    ns "$n" ip -br addr
    ns "$n" ip route
    ns "$n" ip -6 route
    ns "$n" tc qdisc show
    ns "$n" nft list ruleset
  done
  local f
  for f in "$STATE_DIR"/*.log; do
    [[ -e $f ]] || continue
    echo "=== ${f##*/}"
    tail -n 50 "$f"
  done
}

# Checks the tools and kernel features the scenarios need, in a scratch namespace.
cmd_preflight() {
  need_root
  local tool missing=0
  for tool in ip tc nft conntrack python3 openssl setpriv curl awk; do
    command -v "$tool" >/dev/null || {
      echo "missing: $tool" >&2
      missing=1
    }
  done
  ((missing == 0)) || die "install the missing tools"
  local scratch=mnd-preflight
  ip netns del "$scratch" 2>/dev/null || true
  ip netns add "$scratch"
  trap 'ip netns del mnd-preflight 2>/dev/null || true' EXIT
  ip netns exec "$scratch" ip link add pf0 type veth peer name pf1
  ip netns exec "$scratch" tc qdisc add dev pf0 root netem delay 1ms loss 1% ||
    die "tc netem is not available (load sch_netem)"
  ip netns exec "$scratch" nft -f - <<'EOF' || die "nftables lacks a feature the scenarios use"
  table inet mnd_preflight {
    set s4 { type ipv4_addr; }
    set s6 { type ipv6_addr; }
    set f4 { type ipv4_addr . inet_proto . inet_service . inet_service; flags dynamic; size 65536; }
    counter c { }
    chain forward {
      type filter hook forward priority filter; policy accept;
      meta nfproto ipv4 meta l4proto { tcp, udp } meta mark set jhash ct original ip saddr . ct original ip daddr . ct original proto-src . ct original proto-dst . ct original protocol mod 100 seed 0x1 offset 1
      meta nfproto ipv6 meta l4proto { tcp, udp } meta mark set jhash ct original ip6 saddr . ct original ip6 daddr . ct original proto-src . ct original proto-dst . ct original protocol mod 100 seed 0x1 offset 1
      meta mark 1-50 ct direction original meta nfproto ipv4 add @f4 { ip daddr . meta l4proto . th sport . th dport }
      meta mark 1-50 ct direction reply counter name c drop
      ip saddr @s4 accept
      ip6 saddr @s6 accept
      meta l4proto { udp, tcp } th dport 53 accept
      meta l4proto tcp reject with tcp reset
    }
    chain output {
      type filter hook output priority filter; policy accept;
      icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit, nd-router-advert } accept
      icmp type { echo-reply, destination-unreachable, time-exceeded } limit rate over 1/second burst 2 packets drop
      icmpv6 type { echo-reply, destination-unreachable, time-exceeded, packet-too-big } limit rate over 1/second burst 2 packets drop
      icmp type destination-unreachable icmp code frag-needed drop
      meta l4proto { icmp, ipv6-icmp } drop
    }
  }
  table inet mnd_preflight_frag {
    chain prerouting {
      type filter hook prerouting priority -450; policy accept;
      ip frag-off & 0x3fff != 0 drop
      exthdr frag exists drop
    }
  }
  table ip6 mnd_preflight_nat6 {
    chain prerouting {
      type nat hook prerouting priority dstnat; policy accept;
      ip6 daddr 2001:db8:f::53 meta l4proto { udp, tcp } th dport 53 dnat to [2001:db8:f::53]:5353
    }
  }
  table ip mnd_preflight_nat {
    chain prerouting {
      type nat hook prerouting priority dstnat; policy accept;
      udp dport 53 redirect to :53
      ip daddr 192.0.2.53 meta l4proto { udp, tcp } th dport 53 dnat to 192.0.2.53:5353
    }
    chain postrouting {
      type nat hook postrouting priority srcnat; policy accept;
      oifname "pf0" masquerade
    }
  }
EOF
  echo "preflight ok: $(uname -r), $(nft --version), $(tc -V)"
}

cmd_help() {
  cat <<'EOF'
  Usage: lab.sh <command> [arguments]   (as root)

    up [--doq <lab-doq>]     build the namespaces and start the internet's servers
                             (tears down a previous lab first); with --doq, also DNS over
                             QUIC and HTTP/3 on the web server (the lab-doq binary)
    down                     remove the lab
    apply <scenario> [opts]  clear the current scenario and apply another
    reset                    clear the current scenario (back to the baseline)
    list                     list the scenarios
    usage <scenario>         show a scenario's options
    run-host [--] <cmd...>   run a command on the computer as the sudo caller
    exec <node> <cmd...>     run a command in a node (host, router, isp, inet) as root
    counter <node> <name>    print the packets counted by a scenario's counter
    portal-login             let the computer through the captive portal
    status                   print addresses, routes, qdiscs, rules and server logs
    preflight                check the tools and kernel features
EOF
}

main() {
  local cmd=${1:-help}
  [[ $# -gt 0 ]] && shift
  case $cmd in
  up) cmd_up "$@" ;;
  down) cmd_down ;;
  apply) cmd_apply "$@" ;;
  reset) cmd_reset ;;
  list) cmd_list ;;
  usage) cmd_usage "$@" ;;
  run-host) cmd_run_host "$@" ;;
  exec)
    need_root
    [[ $# -ge 2 ]] || die "usage: lab.sh exec <node> <command> [args]"
    ns "$@"
    ;;
  counter) cmd_counter "$@" ;;
  portal-login)
    # shellcheck source=scenarios/captive-portal.sh
    source "$LAB_DIR/scenarios/captive-portal.sh"
    portal_login
    ;;
  status) cmd_status ;;
  preflight) cmd_preflight ;;
  help | -h | --help) cmd_help ;;
  *) die "unknown command '$cmd' (lab.sh help)" ;;
  esac
}

main "$@"
