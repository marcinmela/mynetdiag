# shellcheck shell=bash
# dead-flows: the ISP drops a fixed subset of TCP and UDP flows, chosen by a hash of the
# 5-tuple (nftables jhash). This reproduces the failure Lagtrail grew out of (DESIGN §2):
# some source ports never work, the rest always do. Sourced by lab.sh.

# shellcheck disable=SC2034 # read by lab.sh list
scenario_summary="the ISP drops a stable subset of TCP/UDP 5-tuples (nftables hash)"

scenario_usage() {
  cat <<'EOF'
Usage: lab.sh apply dead-flows [--percent N] [--seed N] [--direction up|down|both]

  --percent N       share of TCP and UDP flows that are dead, 0-100 (default 50)
  --seed N          hash seed (default 1). The same seed gives the same dead flows.
  --direction DIR   up: drop the packets towards the internet; down: let them through and
                    drop only the replies; both (default)

A flow is the conntrack original 5-tuple seen at the ISP (after the router's NAT): source and
destination address, source and destination port, protocol. ICMP is not affected.
Counters: dead_up and dead_down count the packets of dead flows in each direction (on isp),
whether or not that direction is dropped.
Reference: the sets dead4 and dead6 (table inet mnd_scen on isp) list every dead flow seen
towards the internet as "daddr . protocol . sport . dport" (the diagnosis tests' reference).
EOF
}

scenario_apply() {
  local percent=50 seed=1 direction=both
  while (($#)); do
    case $1 in
      --percent) percent=$(need_uint "$1" "${2-}" 0 100) ;;
      --seed) seed=$(need_uint "$1" "${2-}") ;;
      --direction) direction=$(need_direction "$1" "${2-}") ;;
      *) die "dead-flows: unknown option '$1' (lab.sh usage dead-flows)" ;;
    esac
    shift 2
  done
  local drop_up="" drop_down=""
  [[ $direction != down ]] && drop_up=drop
  [[ $direction != up ]] && drop_down=drop
  # The mark is the flow's hash bucket, 1-100; 0 means "not hashed" (not TCP or UDP).
  local rules=""
  if ((percent > 0)); then
    # The sets are filled before the drop, so they list the dead flows in every direction mode.
    rules="meta mark 1-$percent ct direction original meta nfproto ipv4 add @dead4 { ip daddr . meta l4proto . th sport . th dport }
    meta mark 1-$percent ct direction original meta nfproto ipv6 add @dead6 { ip6 daddr . meta l4proto . th sport . th dport }
    meta mark 1-$percent ct direction original counter name dead_up $drop_up
    meta mark 1-$percent ct direction reply counter name dead_down $drop_down"
  fi
  local tuple4="ct original ip saddr . ct original ip daddr . ct original proto-src . ct original proto-dst . ct original protocol"
  local tuple6="ct original ip6 saddr . ct original ip6 daddr . ct original proto-src . ct original proto-dst . ct original protocol"
  ns isp nft -f - <<EOF
table inet mnd_scen {
  counter dead_up { }
  counter dead_down { }
  set dead4 { type ipv4_addr . inet_proto . inet_service . inet_service; flags dynamic; size 65536; }
  set dead6 { type ipv6_addr . inet_proto . inet_service . inet_service; flags dynamic; size 65536; }
  chain forward {
    type filter hook forward priority filter; policy accept;
    meta mark set 0
    meta nfproto ipv4 meta l4proto { tcp, udp } meta mark set jhash $tuple4 mod 100 seed $seed offset 1
    meta nfproto ipv6 meta l4proto { tcp, udp } meta mark set jhash $tuple6 mod 100 seed $seed offset 1
    $rules
  }
}
EOF
}
