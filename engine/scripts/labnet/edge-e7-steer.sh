#!/usr/bin/env bash
#
# E7.5 acceptance: self-steering as shipped. Each node computes its own damped
# verdict for every address it serves (kapkan edge's GET /steer), the
# operator's BGP speaker reads it, and a real router carries only what that
# speaker gives it (engine/docs/edge-spec.md §8, milestone E7). The speaker is
# real bird2 driven by the shipped `kapkan-steer-bird`, run verbatim from this
# checkout — never a copy, never edited — and the router is real bird2 too.
# The rig asserts only the bounds the product and bird promise, with stated
# margins, and records everything the host's load moves.
#
# The topology is edge-e6-anycast.sh's: a router netns (rtr) in front of two
# nodes over two point-to-point legs, the brain, the origin and an ACME CA
# (Pebble) on a service bridge behind the router, a client behind it too. What
# is new: two addresses, 198.51.100.7 and 198.51.100.8, sit on both nodes' lo,
# each announced by one bird static declared `disabled` (a node that boots
# stays out until its consumer's first definite announce); rtr peers with each
# node over direct eBGP (BFD 100 ms x 3, hold 9 s, keepalive 3 s, graceful
# restart off), accepts only the two /32s (`import keep filtered on`, `receive
# limit 8 action disable`) and puts them in its kernel table as one ECMP route;
# nothing else ever adds a route to either address. Every timing is read from
# rtr's own `ip -ts monitor route` against a mark taken just before the
# action. kapkan's own logs are read as slog records (msg and attributes
# compared for equality, never a paraphrased pattern), but for P's one scan
# of the brain's log for any line that names either address; the consumer's
# lines through a stamper; its birdc and curl calls through PATH shims that
# record each call and pass it through unchanged. Beside it, the v1.8 guide's
# withdraw rule runs in watch mode as the negative control: it runs no birdc,
# it only says what it would have done.
#
# "Byte for byte" is one definition for every arm: over a window, rtr's kernel
# route is string-identical at both ends and bird's route identical with each
# path's receive time unchanged (moved only by the realtime clock's own
# measured step, within 20 ms), the FIB monitor saw no message about the
# address, no consumer changed bird for it, and neither node changed its
# verdict to withdraw, nor to drain but for the one drain an arm issues
# inside its own window (A's watch mode, O).
#
# Arms (setup and B always run; ARMS selects the rest, always in this order):
#
#   B. bootstrap: a new address stays out (the new-node drain) until
#      `-s undrain -force` on the first node, which then joins in ten ok ticks;
#      the second node joins by itself once both of its zones answer TLS with
#      their own certificates — the shared zone's validated through the first
#      node by fan-out while the route points there — and is seen held out for
#      fifteen seconds and more with one certificate of two;
#   A. watch mode: a dry consumer runs no birdc at all, logs what it would do,
#      and `-s drain -wait` exits 10 on it; with steering off GET /steer answers
#      404, the consumer holds and `-steer` exits 102;
#   J. a drain is withdrawn in the period that reads it, survives a kapkan edge
#      restart, returns after ten ok ticks, and moves the hold-down ladder in
#      neither direction;
#   K. an address deleted from the kernel is withdrawn as unbound, counts as a
#      flap, and rejoins after its hold-down;
#   C. nginx killed takes the node out of rtr's FIB within 6 s (kapkan's
#      refusals or the consumer's safety, whichever comes first) and back after
#      ten ok ticks; a restart under 1.5 s moves nothing;
#   D. the nginx master SIGKILLed alone: /healthz turns 503 within 1.5 s and
#      the v1.8 rule withdraws, while the workers serve and steering keeps the
#      node announced;
#   E. the hold-down doubles 10, 20, 40, then 60 s, and binds;
#   I. a frozen nginx and exhausted workers are soft: no withdrawal, the report
#      says why, and clients hashed there hang (recorded);
#   G. the consumer's own safety fires on the third refusal with kapkan edge
#      dead or stopped, within 3 x (INTERVAL + 4 s);
#   F. kapkan edge dead on both nodes for a minute: nginx serves, the consumers
#      hold, the v1.8 rule withdraws both; a restart, and a TERM restart from
#      a copy of the same binary at another path, move nothing (no upgrade
#      between versions is run);
#   N. bird killed, restarted and reloaded: the consumer re-enables from the
#      first moment bird answers; `birdc configure` costs up to about one
#      period of a node's share (asserted within 2.5 s at INTERVAL=1), and
#      holds the address out while kapkan edge does not answer;
#   M. rtr's guard: a gone-wrong node's /24 and 0/0 are filtered, a session
#      that floods it is disabled by the receive limit and comes back only on
#      `birdc enable` once the node is fixed;
#   L. below steering: BFD takes a black-holed node out within 1 s, a link down
#      on either side within 1 s, the hold timer without BFD within 12 s;
#   O. the speaker gone: the brain's inventory marks the verdict unread after
#      30 s while another reader polls, `-wait` names that reader and fails,
#      and a node whose reports are dropped while it still polls is marked
#      stale after a minute;
#   Q. twenty idle seconds of probes complete no TLS handshake and write no
#      access record and no nginx line above info;
#   P. the brain is a witness: what it shows requested is what /steer says,
#      it raises common-cause advice when both nodes withdraw one address for
#      one reason and clears it a minute after the first returns, records each
#      change as an event (with ClickHouse); it changes no document, installs
#      nothing, lists neither address among its bans and names neither in its
#      log outside the advice (so it announced nothing for them; its own
#      speaker is not peered with the router here); every BGP socket on a node
#      is bird's;
#   H. eleven causes that must not move a route, each inside one byte-for-byte
#      window with its positive control and its restore: the lever, a flood's
#      zone-wide challenge, the origin stopped or black-holed, the brain killed
#      or dropped, a refused document, a renamed pid file, a deleted
#      certificate, a zone moved away by placement, QUIC blocked. The v1.8 rule
#      withdraws under the lever, the flood, the origin's trouble and the pid
#      file. The placement case is the one honest exception: the node whose
#      last zone moved away stays announced (a closed gate only warns an
#      announced address), so half the hash fails TLS for that name; the rig
#      asserts that and records the mix;
#   R. (last, never restored) ExaBGP on edge-2 driven by `kapkan edge -steer`
#      through a small wrapper: the same verdict reaches rtr, and a subset of
#      C, F and H holds.
#
# Build the binaries for the container arch first (every command below runs
# from the REPO ROOT), extract the ClickHouse binary from the pinned image,
# then run this inside ONE privileged debian:13-slim container (never two rigs
# at once — check `docker ps`; the rig rewrites /etc/hosts and owns /tmp):
#
#   mkdir -p /tmp/lab
#   (cd engine && CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -o /tmp/lab/kapkan ./cmd/kapkan)
#   git clone --depth 1 https://github.com/letsencrypt/pebble /tmp/pebble-src \
#     && (cd /tmp/pebble-src && CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -o /tmp/lab/pebble ./cmd/pebble)
#   c=$(docker create clickhouse/clickhouse-server:25.8) && docker cp "$c:/usr/bin/clickhouse" /tmp/lab/clickhouse && docker rm "$c"
#   docker run --privileged --rm -v /tmp/lab:/lab -v "$PWD:/w" -w /w debian:13-slim \
#     sh -c 'apt-get update -qq && apt-get install -y -qq \
#              iproute2 iptables nginx openssl curl python3 procps iputils-ping ca-certificates tcpdump util-linux bird2 exabgp >/dev/null \
#            && KAPKAN=/lab/kapkan PEBBLE=/lab/pebble CLICKHOUSE=/lab/clickhouse bash engine/scripts/labnet/edge-e7-steer.sh'
#
# Knobs: ARMS="C J" runs setup, B and those arms only; P_EVENTS=0 runs without
# ClickHouse (P then checks that the brain says its events are unavailable);
# either makes the run partial, and a partial run exits 3, never 0.
# WATCHDOG_S caps the whole run (default: twice the budget of the arms
# selected). STEER_BIRD points at another consumer. Exit codes: 0 every check
# passed in a full run, 1 a check failed (a run that did not finish counts as
# one), 2 a gate, 3 a partial run that passed. The logs and numbers.txt land
# in /lab/logs/ (/tmp/lab/logs/ above); quote nothing from an arm marked
# FAILED.
#
set -uo pipefail
export PATH=/usr/local/bin:/usr/sbin:/sbin:/usr/bin:/bin
# One clock, printed one way: `ip -ts monitor`, slog's time= and date all
# print UTC, so the marks and the witnesses compare as they are.
export TZ=UTC LC_ALL=C
REPO=$(cd "$(dirname "$0")/../../.." && pwd)
KAPKAN=${KAPKAN:-/lab/kapkan}
PEBBLE=${PEBBLE:-/lab/pebble}
CLICKHOUSE=${CLICKHOUSE:-/lab/clickhouse}
STEER_BIRD=${STEER_BIRD:-$REPO/engine/deploy/kapkan-steer-bird}
ARMS=${ARMS:-all}
P_EVENTS=${P_EVENTS:-1}
WATCHDOG_S=${WATCHDOG_S:-}
W=/tmp/e7                          # the rig's working directory: helpers, shims, stamped logs, marks

# Addressing (edge-e6-anycast.sh's, with a second address and three more
# client sources). Neither address ever gets a route on rtr but from bird.
VIP1=198.51.100.7                  # shop.test resolves here
VIP2=198.51.100.8                  # reached with --resolve shop.test:443:198.51.100.8
E1=10.0.1.2;  R1=10.0.1.1          # edge-1's end of leg 1, rtr's end
E2=10.0.2.2;  R2=10.0.2.1          # edge-2's end of leg 2, rtr's end
CLI=10.1.0.2; RC=10.1.0.1          # the client behind the router
RUNGSRC=10.1.0.52                  # arm H's lever: every request it sends meets the rung
FLOODSRC=10.1.0.53                 # arm H's flood: the one source that floods
HOLDSRC=10.1.0.54                  # arm I's connection holder
BRAIN=203.0.113.20; ORIGIN=203.0.113.30; CA=203.0.113.40; RSVC=203.0.113.1
ZONE=shop.test                     # global: both nodes serve it, through both addresses
ZONEB=nodeb.test                   # placed on pop-b: only edge-2 serves it, resolved to E2
STATE1=/var/lib/kapkan-edge1; SOCKS1=/run/kapkan-edge1
STATE2=/var/lib/kapkan-edge2; SOCKS2=/run/kapkan-edge2
STALE=5
EXTRA=/tmp/extra-node.conf         # the node-attribution header
EXTRA2=/tmp/extra-node2.conf       # the same plus one more header: a change that re-renders
EXTRA_BROKEN=/tmp/extra-broken.conf
B="http://$BRAIN:8080/api/v1"
export KAPKAN_OP=optok KAPKAN_A1=a1tok KAPKAN_A2=a2tok
# zones_yaml's inputs, at S0's values: edge-e6-anycast.sh's two, and the three
# arm H changes (the zone's challenge, its placement, its extra file).
ZONE_RPS=1000; ZONEB_EXTRA=""; ZONE_CHALLENGE=off; ZONE_HG=""; ZONE_EXTRA=$EXTRA
CH_ON=0                            # 1: ClickHouse beside the brain and storage on (P selected, P_EVENTS=1)
# Request formats: one "code node" line a request.
# from edge-e6-anycast.sh (E6.9), unchanged
W_TCP='%{http_code} %header{x-kapkan-node}\n'
W_H3='%{http_code} %{http_version} %header{x-kapkan-node}\n'
H3TMO=5                            # an h3 request's -m; arm H's QUIC control shortens it

# Counters: every check is counted against the arm it ran in — `say "ARM X —
# …"` opens arm X — so the summary prints each arm's verdict beside its
# numbers, and an arm that failed does not get to narrate a passing run.
PASS=0; FAIL=0
declare -A ARM_P=() ARM_F=() ARM_RAN=() ARM_SECS=()
CUR_ARM=setup

# The processes the rig starts, by what records them (the stop of each is in
# cleanup). Every slot exists from the start, so `set -u` never trips on one.
declare -A BIRD_VARIANT=([rtr]="" [edge1]="" [edge2]="")
EDGE_PID=([1]="" [2]="");     EDGE_VARIANT=([1]="" [2]="");  EDGE_YAML=([1]="" [2]="")
NGINX_PID=([1]="" [2]="");    OLDRULE_PID=([1]="" [2]="")
CONS_PID=([1]="" [2]="");     CONS_DRY=([1]="" [2]="")
MON_PID=""; TD_PIDS=""; HOLD_PID=""; FLOOD_PID=""; E7MON_PID=""; EXA_PID=""; WD_PID=""; TEE_PID=""
# Shared between arms: C's first nginx death (P reads its events), the
# brain's last start (P waits for the advice to settle), the arms' state.
C_TKILL=""; C_TBACK=""; BRAIN_T0=""
# bfb_end's clause 5 expects no verdict change to drain inside the window. An
# arm whose own command drains an address on purpose (A, O) names that
# node/address pair here for the length of its window, as "N/ADDRESS"
# (space-separated when more); the change must then be exactly one drain, and
# still no withdraw.
BFB_DRAIN_OK=""
# Readings the helpers leave for their caller: the first failing condition of
# the steady state, the last /steer answer, the last inventory read.
S0_WHY=""; SR_CODE=""; SR_BODY=""; INV=""
# Arm H's case state (one case at a time).
H_TPC=""; H_TEND=""; H_VIP=""; H_OLD=""; H_OLDV=""; H_FLIPPED=""; H_ET1=""; H_ET2=""; H_FLOOD_T0=""; H_GEN1=""; H_GEN2=""
HOSTS_ADDED=()                     # the /etc/hosts lines the rig added (cleanup drops exactly these)
VIP1_RE=${VIP1//./\\.}; VIP2_RE=${VIP2//./\\.}   # the addresses as regexes: dots escaped
NOTES=()                           # lines the summary prints about what a run did not check
RUN_T0=$EPOCHREALTIME; LOAD_START=$(cut -d' ' -f1-3 /proc/loadavg 2>/dev/null)
# SUMMARY_DONE: the summary is written (cleanup writes it otherwise, marked
# unfinished). STOPPED: the phase after which no arm could start (the steady
# state did not hold and could not be restored), STOP_WHY what the summary
# says about it.
SUMMARY_DONE=0; STOPPED=""; STOP_WHY=""; LOGS=/tmp/e7-logs
VERS_KAPKAN=-; VERS_BIRD=-; VERS_NGINX=-; VERS_EXABGP=-; VERS_CH=-

# ok, bad, say: one check counted against the arm it ran in.
# from edge-e6-anycast.sh (E6.9), unchanged
ok()  { echo "  PASS  $1"; PASS=$((PASS+1)); ARM_P[$CUR_ARM]=$(( ${ARM_P[$CUR_ARM]:-0} + 1 )); }
bad() { echo "  FAIL  $1"; FAIL=$((FAIL+1)); ARM_F[$CUR_ARM]=$(( ${ARM_F[$CUR_ARM]:-0} + 1 )); }
say() {
  echo; echo "== $1 =="
  case $1 in "ARM "*) CUR_ARM=${1#ARM }; CUR_ARM=${CUR_ARM%% *};; esac
}
# info: a line that is no check (what was done, what was seen).
info() { echo "        $1"; }
# arm_verdict X — the verdict line the summary prints for arm X.
# from edge-e6-anycast.sh (E6.9), changed: no leading blanks (numbers.txt's
# format), `setup` has its own label, and an arm that never ran says so
arm_verdict() {
  local p=${ARM_P[$1]:-0} f=${ARM_F[$1]:-0} label="arm $1"
  [ "$1" = setup ] && label=setup
  if [ "$1" != setup ] && [ -z "${ARM_RAN[$1]:-}" ]; then
    echo "[$label: NOT RUN]"
  elif [ "$f" -eq 0 ]; then
    echo "[$label: PASS, $p of $p checks]"
  else
    echo "[$label: FAILED $f of $((p + f)) checks — the lines above describe a passing run, not this one; read the FAIL lines]"
  fi
}
# host_load1 — the host's newest load1 sample, when a wrapper outside the
# container appends "EPOCH LOAD1 LOAD5 LOAD15" from the host's uptime to
# /lab/host-load.txt every 10 s (under Docker Desktop /proc/loadavg is the
# VM's, which does not see the host's other work); "-" when there is no such
# file (on a Linux host, load1 already is the host's), or when its newest
# sample is over 30 s old (a frozen file is no sample).
host_load1() {
  local l
  l=$(tail -n 1 /lab/host-load.txt 2>/dev/null | tr -d ',' |
    awk -v now="${EPOCHREALTIME%.*}" '$1 ~ /^[0-9]+$/ && now - $1 <= 30 && now - $1 >= -30 {print $2}')
  echo "${l:--}"
}
# num ARM NAME VALUE UNIT VERDICT BOUND — one line of numbers.txt. VERDICT is
# PASS or FAIL for an asserted number (its check's), REC for a recorded one;
# the summary turns every number of a failed arm into FAIL. A value is one
# token: blanks inside it become "_", an empty one "none" (nothing measured).
num() {
  local v=${3:-} b=${6:--} l1
  v=${v//[[:space:]]/_}; [ -n "$v" ] || v=none
  b=${b//[[:space:]]/_}
  l1=$(cut -d' ' -f1 /proc/loadavg 2>/dev/null)
  printf 'arm=%s name=%s value=%s unit=%s verdict=%s bound=%s load1=%s host_load1=%s\n' \
    "$1" "$2" "$v" "$4" "$5" "$b" "${l1:--}" "$(host_load1)" >> "$W/numbers.lines"
}

# ================================================================ network, bird, the consumer, the clocks
# The topology, bird on the router and on both nodes, the consumer under its
# shims, and the clocks every arm reads. Functions only (and the few globals
# they keep): setup calls them.
#
#        edge1 (AS 65001)                        edge2 (AS 65002)
#   lo 198.51.100.7/32, .8/32               lo 198.51.100.7/32, .8/32
#   e1-r 10.0.1.2/30                        e2-r 10.0.2.2/30
#          |                                       |
#   r-e1 10.0.1.1/30 ------- rtr (AS 65000) ------ r-e2 10.0.2.1/30
#                      r-cli 10.1.0.1/24    r-svc 203.0.113.1/24
#                            |                     |
#              cli: cli-r 10.1.0.2/24       brsvc: brain .20, origin .30, ca .40
#
# Every route the router has to either address comes from bird: each node
# has one static per address, declared `disabled`, and only that node's
# consumer (kapkan-steer-bird, run verbatim from the checkout) enables it.
# Nothing here adds a route to either address by hand.

# This part's own state, beside the head's (BIRD_VARIANT, CONS_PID, CONS_DRY,
# MON_PID, HOLD_PID, EXA_PID, C_TKILL, C_TBACK, BFB_DRAIN_OK).
declare -A BIRD_CONF=([rtr]="" [edge1]="" [edge2]="")   # the variant last written to each bird.conf
declare -A BFB_T0=() BFB_ADDRS=() BFB_CLK=()   # byte for byte: each window's mark, its addresses, the clocks' offset
MON_SELFTEST=0       # 1 once the FIB monitor showed the rig's own add and delete
BFB_WRAPPER=""       # arm R: edge-2 speaks through ExaBGP; byte for byte reads this wrapper log instead of its consumer's
EXA_WRAP_PID=""      # arm R: steer-exabgp.sh, ExaBGP's API process
G_TFIRE=""           # arm G: the start of the safety's first birdc disable
REAL_BIRDC=""; REAL_CURL=""   # the binaries behind the shims

# -------------------------------------------------------- topology helpers
# from edge-e6-anycast.sh (E6.9), unchanged
add_ns() { ip netns add "$1"; ip netns exec "$1" ip link set lo up; ip netns exec "$1" sysctl -wq net.ipv4.conf.all.rp_filter=0 2>/dev/null; }
# from edge-e6-anycast.sh (E6.9), unchanged
leg() { # NS IFNAME IP/CIDR PEERNAME PEERIP/CIDR  (peer end lands in rtr)
  local ns=$1 ifn=$2 addr=$3 peer=$4 paddr=$5
  ip link add "$ifn" type veth peer name "$peer"
  ip link set "$ifn" netns "$ns"; ip link set "$peer" netns rtr
  ip netns exec "$ns" ip addr add "$addr" dev "$ifn"; ip netns exec "$ns" ip link set "$ifn" up
  ip netns exec rtr ip addr add "$paddr" dev "$peer"; ip netns exec rtr ip link set "$peer" up
}
# from edge-e6-anycast.sh (E6.9), unchanged
svc() { # NS IP
  local ns=$1 ip=$2 h="v$1"
  ip link add "$h" type veth peer name "${h}p"
  ip link set "${h}p" master brsvc; ip link set "${h}p" up
  ip link set "$h" netns "$ns"
  ip netns exec "$ns" ip addr add "$ip/24" dev "$h"; ip netns exec "$ns" ip link set "$h" up
  ip netns exec "$ns" ip route add default via $RSVC
}
# from edge-e6-anycast.sh (E6.9), unchanged
hashpol()    { ip netns exec rtr sysctl -wq net.ipv4.fib_multipath_hash_policy="$1"; ip netns exec rtr ip route flush cache; }

# The two addresses on a node's loopback, where kapkan edge's probe looks for
# them: vip_add N A, vip_del N A, vip_held N A; vips_restore puts all four
# back (idempotent).
vip_add()  { ip -n "edge$1" addr replace "$2/32" dev lo; }
vip_del()  { ip -n "edge$1" addr del "$2/32" dev lo; }
vip_held() { local out; out=$(ip -n "edge$1" -4 addr show dev lo 2>/dev/null); grep -qF "inet $2/32 " <<< "$out"; }
vips_restore() { local n a; for n in 1 2; do for a in "$VIP1" "$VIP2"; do vip_add "$n" "$a"; done; done; }

# blackhole_on NS IF / blackhole_off NS IF — everything in and out of IF
# dropped inside NS: to bird's BFD and BGP the peer falls silent while the
# link stays up. Off deletes exactly those two rules, never a flush.
blackhole_on()  { printf '*filter\n-I INPUT -i %s -j DROP\n-I OUTPUT -o %s -j DROP\nCOMMIT\n' "$2" "$2" | ip netns exec "$1" iptables-restore --noflush; }
blackhole_off() { local rc=0; ip netns exec "$1" iptables -D INPUT -i "$2" -j DROP || rc=1; ip netns exec "$1" iptables -D OUTPUT -o "$2" -j DROP || rc=1; return "$rc"; }

# brain_drop_on / brain_drop_off — the brain unreachable from both nodes and
# from nowhere else: a blackhole rule in the router for what comes in on each
# node's leg towards the brain, so a node's connection hangs as on a lost
# path. Off deletes both rules by their full spec.
brain_drop_on()  { local i rc=0; for i in r-e1 r-e2; do ip netns exec rtr ip rule add pref 100 iif "$i" to "$BRAIN/32" blackhole || rc=1; done; return "$rc"; }
brain_drop_off() { local i rc=0; for i in r-e1 r-e2; do ip netns exec rtr ip rule del pref 100 iif "$i" to "$BRAIN/32" blackhole || rc=1; done; return "$rc"; }

# net_up — the seven namespaces and their legs, both addresses on both nodes'
# loopback, the L4 hash, /etc/hosts, and the helper programs. No route to
# either address: bird brings them.
net_up() {
  local ns n a held=0 routes
  mkdir -p "$W"
  net_progs
  net_shims || bad "birdc or curl is missing: the consumer's shims have nothing to call"
  for ns in rtr edge1 edge2 brain origin ca cli; do add_ns "$ns"; done
  ip netns exec rtr sysctl -wq net.ipv4.ip_forward=1
  leg edge1 e1-r  "$E1/30"  r-e1  "$R1/30"
  leg edge2 e2-r  "$E2/30"  r-e2  "$R2/30"
  leg cli   cli-r "$CLI/24" r-cli "$RC/24"
  # Three more client sources, one job each, so that what an arm does to one
  # (a challenge under the lever, a flood, held connections) never follows
  # the client's own requests.
  ip netns exec cli ip addr add "$RUNGSRC/24" dev cli-r
  ip netns exec cli ip addr add "$FLOODSRC/24" dev cli-r
  ip netns exec cli ip addr add "$HOLDSRC/24" dev cli-r
  # The service network (brain, origin, CA) hangs off the router on a bridge:
  # the nodes reach the brain by unicast, and the CA reaches the zone through
  # the shared address, so validation crosses the hash.
  ip link add brsvc type bridge; ip link set brsvc up
  ip link add r-svc type veth peer name r-svcp
  ip link set r-svcp master brsvc; ip link set r-svcp up
  ip link set r-svc netns rtr
  ip netns exec rtr ip addr add "$RSVC/24" dev r-svc; ip netns exec rtr ip link set r-svc up
  svc brain "$BRAIN"; svc origin "$ORIGIN"; svc ca "$CA"
  ip netns exec edge1 ip route add default via "$R1"
  ip netns exec edge2 ip route add default via "$R2"
  ip netns exec cli   ip route add default via "$RC"
  vips_restore
  hashpol 1
  # /etc/hosts is a bind mount: lines are added in place, never by replacing
  # the file. The container's own name resolves locally, or every getfqdn()
  # (Python's HTTP server, ExaBGP) waits out a resolver that is not there.
  hosts_add "$VIP1 $ZONE"; hosts_add "$E2 $ZONEB"; hosts_add "127.0.1.1 $(uname -n)"
  if ip netns exec cli ping -c1 -W1 "$E1" >/dev/null 2>&1 && ip netns exec cli ping -c1 -W1 "$E2" >/dev/null 2>&1; then
    ok "the client reaches both nodes' unicast addresses through the router"
  else
    bad "no path from the client to the nodes (the topology is broken; nothing below is meaningful)"
  fi
  if ip netns exec cli ping -c1 -W1 "$BRAIN" >/dev/null 2>&1 && ip netns exec edge1 ping -c1 -W1 "$BRAIN" >/dev/null 2>&1 &&
     ip netns exec edge2 ping -c1 -W1 "$BRAIN" >/dev/null 2>&1; then
    ok "the brain's address answers from the client and from both nodes, by unicast"
  else
    bad "the brain's address does not answer from the client and both nodes"
  fi
  for n in 1 2; do for a in "$VIP1" "$VIP2"; do vip_held "$n" "$a" && held=$((held + 1)); done; done
  routes=$(ip -n rtr route show "$VIP1/32"; ip -n rtr route show "$VIP2/32")
  if [ "$held" = 4 ] && [ -z "$routes" ]; then
    ok "$VIP1 and $VIP2 sit on both nodes' loopback, and the router has no route to either: only bird adds one"
  else
    bad "addresses on the nodes' loopback: $held of 4; the router's routes to them: '$(tr -s ' \n' ' ' <<< "$routes")'"
  fi
  if [ "$(ip netns exec rtr sysctl -n net.ipv4.fib_multipath_hash_policy)" = 1 ]; then
    ok "the router hashes on L4 (fib_multipath_hash_policy 1): a batch of fresh connections spreads over both nodes"
  else
    bad "the router's multipath hash policy is $(ip netns exec rtr sysctl -n net.ipv4.fib_multipath_hash_policy), not 1"
  fi
}

# ------------------------------------------------------------------- bird
# bird_conf_rtr normal|nobfd|r — the router: one eBGP session per node, BFD
# 100 ms x 3, hold 9 / keepalive 3, no graceful restart, and the guard: only
# the two /32s are imported (tagged NO_EXPORT), what is filtered is kept so
# the receive limit counts it, and 8 routes from one node disable its session
# until `birdc enable`. nobfd: no BFD on either session (the hold timer
# alone). r: no BFD on edge-2's session (ExaBGP has none). The normal text is
# also kept as bird-rtr.conf.s0, the reference the steady state compares with.
bird_conf_rtr() {
  local bfd=on e2opt=""
  case $1 in
    normal) ;;
    nobfd) bfd=off ;;
    r) e2opt=" bfd off;" ;;
    *) echo "bird_conf_rtr: unknown variant '$1'" >&2; return 1 ;;
  esac
  cat > "$W/bird-rtr.conf" <<EOF
log "/tmp/bird-rtr.log" all;
timeformat log iso long ms;
debug protocols { states, events };
router id 10.0.0.254;

define VIPS = [ 198.51.100.7/32, 198.51.100.8/32 ];

protocol device { }

protocol bfd {
  interface "r-e*" { interval 100 ms; multiplier 3; };
}

protocol kernel {
  ipv4 { import none; export where source = RTS_BGP; };
  merge paths on;
}

filter from_node {
  if net.type = NET_IP4 && net ~ VIPS then {
    bgp_community.add((65535, 65281));   # NO_EXPORT
    accept;
  }
  reject;
}

template bgp node {
  local as 65000;
  hold time 9;
  keepalive time 3;
  bfd $bfd;
  graceful restart off;
  ipv4 {
    import filter from_node;
    import keep filtered on;
    receive limit 8 action disable;
    export none;
  };
}

protocol bgp e1 from node { neighbor 10.0.1.2 as 65001; }
protocol bgp e2 from node { neighbor 10.0.2.2 as 65002;$e2opt }
EOF
  [ "$1" = normal ] && cp "$W/bird-rtr.conf" "$W/bird-rtr.conf.s0"
  BIRD_CONF[rtr]=$1
}

# bird_conf_node N normal|nobfd|wrong — node N: one static per address,
# declared disabled (the consumer enables it), exported to the router over
# one eBGP session; the node has no kernel protocol, so no static reaches its
# own FIB. wrong (edge-1 only): a node gone wrong that exports everything,
# a covering /24 and a default among it, plus eight more /32s held disabled
# for arm M to enable at once. The normal text is also kept as .conf.s0.
bird_conf_node() {
  local n=$1 bfd=on exp='export where source = RTS_STATIC && net ~ VIPS;'
  case $2 in
    normal | wrong) ;;
    nobfd) bfd=off ;;
    *) echo "bird_conf_node: unknown variant '$2'" >&2; return 1 ;;
  esac
  [ "$2" = wrong ] && exp='export all;'
  {
    cat <<EOF
log "/tmp/bird-edge$n.log" all;
timeformat log iso long ms;
debug protocols { states, events };
router id 10.0.$n.2;

define VIPS = [ 198.51.100.7/32, 198.51.100.8/32 ];

protocol device { }

protocol bfd {
  interface "e$n-r" { interval 100 ms; multiplier 3; };
}

protocol static vip_7 { ipv4; route 198.51.100.7/32 via "lo"; disabled; }
protocol static vip_8 { ipv4; route 198.51.100.8/32 via "lo"; disabled; }
EOF
    if [ "$2" = wrong ]; then
      cat <<'EOF'
protocol static bogus24 { ipv4; route 198.51.100.0/24 via "lo"; }
protocol static default4 { ipv4; route 0.0.0.0/0 via "lo"; }
protocol static spam { ipv4; route 192.0.2.1/32 via "lo"; route 192.0.2.2/32 via "lo"; route 192.0.2.3/32 via "lo"; route 192.0.2.4/32 via "lo"; route 192.0.2.5/32 via "lo"; route 192.0.2.6/32 via "lo"; route 192.0.2.7/32 via "lo"; route 192.0.2.8/32 via "lo"; disabled; }
EOF
    fi
    cat <<EOF

protocol bgp rtr {
  local as 6500$n;
  neighbor 10.0.$n.1 as 65000;
  hold time 9;
  keepalive time 3;
  bfd $bfd;
  graceful restart off;
  ipv4 { import none; $exp };
}
EOF
  } > "$W/bird-edge$n.conf"
  [ "$2" = normal ] && cp "$W/bird-edge$n.conf" "$W/bird-edge$n.conf.s0"
  BIRD_CONF[edge$n]=$2
}

# bird_start NAME (rtr|edge1|edge2) — bird in netns NAME on
# $W/bird-NAME.conf; it daemonizes, and this waits for its control socket.
# A variant changes only by bird_stop and bird_start, never by `birdc
# configure` with a changed file. BIRD_VARIANT[NAME] says what it runs.
bird_start() {
  local i
  rm -f "/run/bird-$1.ctl"
  ip netns exec "$1" bird -c "$W/bird-$1.conf" -s "/run/bird-$1.ctl" -P "/run/bird-$1.pid" || return 1
  for i in $(seq 1 100); do
    if [ -S "/run/bird-$1.ctl" ]; then BIRD_VARIANT[$1]=${BIRD_CONF[$1]:-}; return 0; fi
    sleep 0.05
  done
  return 1
}
# bird_stop NAME — SIGTERM, then up to 5 s for it to exit (a zombie counts
# as gone: whoever inherited the daemon reaps it in its own time).
bird_stop() {
  local p i
  BIRD_VARIANT[$1]=""
  p=$(cat "/run/bird-$1.pid" 2>/dev/null) || return 0
  kill "$p" 2>/dev/null
  for i in $(seq 1 50); do alive "$p" || break; sleep 0.1; done
  rm -f "/run/bird-$1.pid" "/run/bird-$1.ctl"
}
# bird_kill NAME — SIGKILL, as a crash: the pid file and the socket file stay.
bird_kill() { BIRD_VARIANT[$1]=""; kill -9 "$(cat "/run/bird-$1.pid" 2>/dev/null)" 2>/dev/null; }
bc()  { local n=$1; shift; birdc -s "/run/bird-$n.ctl" "$@" </dev/null; }     # the rig's own birdc: never the shim
est() { bc rtr show protocols "$1" 2>/dev/null | grep -q Established; }          # e1 | e2, on rtr
wait_est() { local i; for i in $(seq 1 $(( ${2:-30} * 20 ))); do est "$1" && return 0; sleep 0.05; done; return 1; }
# wait_est_at P S — wait_est that prints the moment the session was seen
# Established (nothing, rc 1, when it never was).
wait_est_at() { local i; for i in $(seq 1 $(( ${2:-30} * 20 ))); do est "$1" && { echo "$EPOCHREALTIME"; return 0; }; sleep 0.05; done; return 1; }
bfd_up() { [ "$(bc rtr show bfd sessions | grep -c ' Up ')" = "2" ]; }
wait_bfd() { local i; for i in $(seq 1 $(( ${1:-10} * 10 ))); do bfd_up && return 0; sleep 0.1; done; return 1; }   # [S]
bird_ok() { bc "$1" show status >/dev/null 2>&1; }   # NAME: bird answers on its socket
# bird_ok_at NAME S — the first moment bird answers on its socket (50-ms
# polls, up to S seconds), printed; nothing if it never did.
bird_ok_at() { local i; for i in $(seq 1 $(( ${2:-5} * 20 ))); do bird_ok "$1" && { echo "$EPOCHREALTIME"; return 0; }; sleep 0.05; done; return 1; }
# fib_both — both addresses on both nodes in the router's FIB; fib_both_back
# S waits up to S seconds for it.
fib_both() { [ "$(fib_nhs "$VIP1")" = "$E1,$E2" ] && [ "$(fib_nhs "$VIP2")" = "$E1,$E2" ]; }
fib_both_back() { until_ok "${1:-30}" fib_both >/dev/null; }

# birds_up — setup: the three birds on their normal configurations, both
# sessions Established and both BFD sessions up. No route to either address
# yet: the statics stay disabled until a consumer enables them.
birds_up() {
  local name t
  bird_conf_rtr normal; bird_conf_node 1 normal; bird_conf_node 2 normal
  for name in rtr edge1 edge2; do
    bird_start "$name" || bad "bird did not start in $name: $(tail -3 "/tmp/bird-$name.log" 2>/dev/null | tr '\n' ' ')"
  done
  t=$EPOCHREALTIME
  if wait_est e1 30 && wait_est e2 30 && wait_bfd 10; then
    ok "bird runs on the router and both nodes: both eBGP sessions Established and both BFD sessions up, $(ms "$t" "$EPOCHREALTIME") ms after start"
  else
    bad "bird sessions after 30 s: e1 $(est e1 && echo up || echo down), e2 $(est e2 && echo up || echo down), BFD $(bc rtr show bfd sessions 2>&1 | grep -c ' Up ') of 2 up"
  fi
}

# --------------------------------------------------------------- consumer
# The shims: $W/shim-N/birdc and $W/shim-N/curl, first on the consumer's
# PATH. Each records its call's start and, after the call, its exit code, and
# passes stdin, stdout, stderr and the exit code through unchanged. They do
# not exec: the record needs the exit code. The consumer is sequential, so
# lines never interleave.
net_shims() {
  local n tool real
  REAL_BIRDC=$(command -v birdc) || REAL_BIRDC=""
  REAL_CURL=$(command -v curl) || REAL_CURL=""
  for n in 1 2; do
    mkdir -p "$W/shim-$n"
    for tool in birdc curl; do
      if [ "$tool" = birdc ]; then real=$REAL_BIRDC; else real=$REAL_CURL; fi
      cat > "$W/shim-$n/$tool" <<EOF
#!/bin/bash
t=\$EPOCHREALTIME
$real "\$@"; rc=\$?
printf '%s rc=%s %s\n' "\$t" "\$rc" "\$*" >> $W/$tool-$n.log
exit "\$rc"
EOF
      chmod 0755 "$W/shim-$n/$tool"
      : > "$W/$tool-$n.log"
    done
  done
  [ -n "$REAL_BIRDC" ] && [ -n "$REAL_CURL" ]
}

stamp() { local l; while IFS= read -r l; do printf '%s %s\n' "$EPOCHREALTIME" "$l"; done; }

# consumer_start N [DRY=0] — the shipped consumer, verbatim from the
# checkout, as root in edgeN's netns, its environment from a file as the
# unit's EnvironmentFile gives it, no systemd. Its output is stamped line by
# line into $W/steer-N.log. Returns once its own start line is there; MAIN
# shell only (it sets CONS_PID and CONS_DRY). A consumer already running in
# that netns is never joined by a second one.
consumer_start() {
  local n=$1 dry=${2:-0} t0=$EPOCHREALTIME i p
  if p=$(consumer_pid "$n"); then
    echo "consumer_start: edge-$n's consumer already runs (pid $p)" >&2
    return 1
  fi
  cat > "$W/steer-$n.env" <<EOF
DRY=$dry
INTERVAL=1
STATUS_LISTEN=127.0.0.1:910$n
BIRD_SOCKET=/run/bird-edge$n.ctl
STEER_MAP="198.51.100.7=vip_7 198.51.100.8=vip_8"
EOF
  # shellcheck source=/dev/null # the env file is written just above
  ( set -a; . "$W/steer-$n.env"; set +a
    exec ip netns exec "edge$n" env PATH="$W/shim-$n:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" \
      /bin/sh "$STEER_BIRD" ) 2>&1 | stamp >> "$W/steer-$n.log" &
  for i in $(seq 1 50); do
    if p=$(consumer_pid "$n") &&
       clog_first "$n" "^<6>start dry=$dry interval=1 status_listen=127\.0\.0\.1:910$n bird_socket=/run/bird-edge$n\.ctl consumer=kapkan-steer-bird map=\"198\.51\.100\.7=vip_7 198\.51\.100\.8=vip_8\"\$" "$t0" >/dev/null; then
      CONS_PID[$n]=$p; CONS_DRY[$n]=$dry
      return 0
    fi
    sleep 0.1
  done
  return 1
}
# consumer_pid N — the consumer's own sh in edgeN. Its $( ) subshells share
# its command line, so a match whose parent matches too is skipped.
consumer_pid() {
  local p pp
  for p in $(ip netns pids "edge$1" 2>/dev/null); do
    is_consumer "$p" || continue
    pp=$(awk '/^PPid:/ { print $2 }' "/proc/$p/status" 2>/dev/null)
    is_consumer "$pp" || { echo "$p"; return 0; }
  done
  return 1
}
# is_consumer PID — its command line is `/bin/sh $STEER_BIRD` (a plain
# prefix comparison: the path is no pattern).
is_consumer() {
  local c
  [ -n "${1:-}" ] || return 1
  c=$(tr '\0' ' ' 2>/dev/null < "/proc/$1/cmdline") || return 1
  case $c in "/bin/sh $STEER_BIRD "*) return 0 ;; esac
  return 1
}
# consumer_stop N [SIG=TERM] — signal the consumer's sh and wait up to 3 s
# for it to go; its stamper ends on EOF once the last child holding the pipe
# (a sleep) has finished. MAIN shell only (CONS_PID).
consumer_stop() {
  local n=$1 p=${CONS_PID[$1]:-} i
  [ -n "$p" ] || p=$(consumer_pid "$n") || return 0
  kill -"${2:-TERM}" "$p" 2>/dev/null
  for i in $(seq 1 30); do alive "$p" || break; sleep 0.1; done
  CONS_PID[$n]=""
  ! alive "$p"
}
consumer_alive() { alive "${CONS_PID[$1]:-}"; }   # N

# consumers_up — setup: both consumers live. Until kapkan edge answers they
# hold: nobody owns the read address.
consumers_up() {
  local n
  for n in 1 2; do
    if consumer_start "$n" 0; then
      ok "edge-$n's consumer runs the shipped kapkan-steer-bird, live, in edge$n's netns under its birdc and curl shims (pid ${CONS_PID[$n]})"
    else
      bad "edge-$n's consumer did not start: $(tail -3 "$W/steer-$n.log" 2>/dev/null | tr '\n' ' ')"
    fi
  done
}

# ---------------------------------------------------------------- clocks
# Every instant is $EPOCHREALTIME (the container's one clock, TZ=UTC). The
# router's FIB changes are read from its own `ip -ts monitor route`; kapkan's
# records from its slog lines; the consumer's from its stamped output and its
# shims' call logs.
ms() { awk -v a="$1" -v b="$2" 'BEGIN { printf "%.1f", (b - a) * 1000 }'; }
snooze() { sleep "$1" & wait $!; }   # a long wait the watchdog's TERM can cut short
# msd A B — (B - A) in ms, or `none` when either is missing; sd A B the same
# in seconds; tadd T S — T + S; after S — now + S; past E — now is at or
# after E; sleep_until E — sleep until E (snooze from 10 s on).
msd() { if [ -n "${1:-}" ] && [ -n "${2:-}" ] && [ "$1" != - ] && [ "$2" != - ]; then ms "$1" "$2"; else echo none; fi; }
sd()  { if [ -n "${1:-}" ] && [ -n "${2:-}" ] && [ "$1" != - ] && [ "$2" != - ]; then awk -v a="$1" -v b="$2" 'BEGIN { printf "%.3f", b - a }'; else echo none; fi; }
tadd() { awk -v t="$1" -v s="$2" 'BEGIN { printf "%.6f\n", t + s }'; }
after() { tadd "$EPOCHREALTIME" "$1"; }
past() { awk -v e="$1" -v t="$EPOCHREALTIME" 'BEGIN { exit !(t >= e) }'; }
sleep_until() {
  local s
  s=$(awk -v e="$1" -v t="$EPOCHREALTIME" 'BEGIN { d = e - t; printf "%.3f", (d > 0 ? d : 0) }')
  if awk -v s="$s" 'BEGIN { exit !(s >= 10) }'; then snooze "$s"; else sleep "$s"; fi
}
# until_ok S CMD... — run CMD every 0.2 s until it succeeds or S seconds
# pass; prints what the successful run printed. CMD runs in a subshell, so
# never one that counts a check.
until_ok() {
  local end out
  end=$(after "$1"); shift
  while :; do
    if out=$("$@"); then [ -z "$out" ] || printf '%s\n' "$out"; return 0; fi
    past "$end" && return 1
    sleep 0.2
  done
}
rx() { printf '%s' "${1//./\\.}"; }   # an address as a regex: its dots escaped

# mon_start — the router's FIB monitor, before any bird starts, and its
# self-test: it must show an add and a delete the rig makes itself, or every
# "no FIB change" below would pass on a dead witness. The pair is made again
# on each try, so a monitor slow to subscribe costs a try, not the run.
mon_start() {
  local t i
  : > "$W/fib.log"
  ip -n rtr -ts monitor route > "$W/fib.log" 2>&1 & MON_PID=$!
  sleep 0.3; t=$EPOCHREALTIME
  MON_SELFTEST=0
  for i in $(seq 1 20); do
    ip -n rtr route add blackhole 192.0.2.99/32; ip -n rtr route del blackhole 192.0.2.99/32
    sleep 0.1
    python3 "$W/fibev.py" "$W/fib.log" selftest "$t" && { MON_SELFTEST=1; break; }
  done
  if [ "$MON_SELFTEST" = 1 ]; then
    ok "the router's FIB monitor sees an add and a delete (self-test)"
  else
    bad "the router's FIB monitor did not show its own add and delete of 192.0.2.99 in 20 tries: $(tail -3 "$W/fib.log" | tr '\n' ' ')"
  fi
}
# fib_first ADDR EXP T0 — the first monitor message about ADDR at or after
# T0 that satisfies EXP (gone:A, has:A, absent, any): its epoch, or nothing
# (rc 1). fib_wait ADDR EXP T0 SECS polls it every 0.2 s for up to SECS.
fib_first() { local out; out=$(python3 "$W/fibev.py" "$W/fib.log" first "$@" 2>/dev/null) || return 1; printf '%s\n' "${out%%$'\t'*}"; }
fib_wait() { until_ok "${4:-10}" fib_first "$1" "$2" "$3"; }
# fib_count ADDR T0 T1 — the monitor's messages about ADDR in [T0, T1]
# (`error` when the log cannot be read); fib_list the same, one a line.
fib_count() { local out; if out=$(python3 "$W/fibev.py" "$W/fib.log" count "$@") && [ -n "$out" ]; then echo "$out"; else echo error; fi; }
fib_list() { python3 "$W/fibev.py" "$W/fib.log" list "$@"; }
fib_nhs() { ip -n rtr route show "$1/32" | grep -o 'via [0-9.]*' | awk '{print $2}' | sort | paste -sd, -; }

# The log matchers (logq.py). lq_first prints the first match's epoch and
# fails when there is none; lq_count prints the number of matches, or
# `error` when the log cannot be read: a missing log is never "no match".
lq_first() { local out; out=$(python3 "$W/logq.py" "$@") || return 1; [ -n "$out" ] || return 1; printf '%s\n' "${out%%$'\t'*}"; }
lq_count() {
  local out
  out=$(python3 "$W/logq.py" "$@") || { echo error; return 1; }
  if [ -z "$out" ]; then echo 0; else printf '%s\n' "$out" | awk 'END { print NR }'; fi
}
nlog()       { local n=$1; shift; python3 "$W/logq.py" slog "/tmp/edge$n.log" "$@"; }       # N T0 T1 MSG [K=V]...
nlog_first() { local n=$1 t0=$2; shift 2; lq_first slog "/tmp/edge$n.log" "$t0" inf "$@"; } # N T0 MSG [K=V]...
nlog_count() { local n=$1; shift; lq_count slog "/tmp/edge$n.log" "$@"; }                  # N T0 T1 MSG [K=V]...
# nlog_vc N TARGET FROM TO REASON T0 [T1] — kapkan edge's record of a
# verdict change (`*`: any value): the first one's epoch, or with T1 the
# number of them.
nlog_vc() {
  local n=$1 tg=$2 fr=$3 to=$4 rs=$5 t0=$6 t1=${7:-}
  if [ -n "$t1" ]; then
    nlog_count "$n" "$t0" "$t1" 'steering verdict changed' "target=$tg" "from=$fr" "to=$to" "reason=$rs"
  else
    nlog_first "$n" "$t0" 'steering verdict changed' "target=$tg" "from=$fr" "to=$to" "reason=$rs"
  fi
}
blog_first() { local t0=$1; shift; lq_first slog /tmp/brain.log "$t0" inf "$@"; }          # T0 MSG [K=V]...
blog_count() { lq_count slog /tmp/brain.log "$@"; }                                         # T0 T1 MSG [K=V]...
clog()       { python3 "$W/logq.py" stamped "$W/steer-$1.log" "$3" "${4:-inf}" "$2"; }    # N RE T0 [T1]: the lines
clog_first() { lq_first stamped "$W/steer-$1.log" "$3" inf "$2"; }                         # N RE T0
clog_count() { lq_count stamped "$W/steer-$1.log" "$3" "$4" "$2"; }                        # N RE T0 T1
# clog_text N RE T0 — the first matching consumer line's text.
clog_text()  { local out; out=$(clog "$1" "$2" "$3") || return 1; [ -n "$out" ] || return 1; out=${out%%$'\n'*}; printf '%s\n' "${out#*$'\t'}"; }
shim_count() { lq_count stamped "$W/$2-$1.log" "$4" "$5" "$3"; }                          # N birdc|curl RE T0 T1
shim_times() { python3 "$W/logq.py" stamped "$W/$2-$1.log" "$4" "$5" "$3" | cut -f1; }     # N birdc|curl RE T0 T1
shim_lines() { python3 "$W/logq.py" stamped "$W/$2-$1.log" "$4" "$5" "$3"; }               # N birdc|curl RE T0 T1

# steer_snap N A — one rig read of edge-N's /steer for A (steer_get) on one
# line: CODE VERDICT REASON LEVEL UNTIL SINCE AT PROBE FROZEN PROBE_ERROR
# UNBOUND TERMINATOR. Times are epochs; an absent field reads `-` (absent
# means zero); PROBE_ERROR is `set` or `-`. snap_is N A CODE VERDICT prints
# the snapshot when it has that code and verdict (rc 1 otherwise);
# hold_over N A: no hold-down runs for A (`until` absent or past).
steer_snap() { steer_get "$1" "$2" | python3 "$W/steerq.py"; }
snap_is() { local s; s=$(steer_snap "$1" "$2"); case $s in "$3 $4 "*) printf '%s\n' "$s"; return 0 ;; esac; return 1; }
hold_over() {
  local u
  u=$(steer_snap "$1" "$2" | awk '{ print $5 }')
  [ "$u" = - ] || awk -v u="${u:-x}" -v t="$EPOCHREALTIME" 'BEGIN { exit !(u ~ /^[0-9.]+$/ && t > u) }'
}

# Numbers. within VALUE BOUND: VALUE is a number inside BOUND (<=X >=X <X >X
# =X [A,B]); numchk ARM NAME VALUE UNIT BOUND TEXT asserts it (one check, one
# number line); numrec records one; delta A B is B - A for two counter
# readings (`none` when either is missing).
within() {
  awk -v v="$1" -v b="$2" 'BEGIN {
    if (v !~ /^-?[0-9]+(\.[0-9]+)?$/) exit 1
    v += 0
    if (b ~ /^\[/) { gsub(/\[|\]/, "", b); split(b, r, ","); exit !(v >= r[1] + 0 && v <= r[2] + 0) }
    if (b ~ /^<=/) exit !(v <= substr(b, 3) + 0)
    if (b ~ /^>=/) exit !(v >= substr(b, 3) + 0)
    if (b ~ /^</) exit !(v < substr(b, 2) + 0)
    if (b ~ /^>/) exit !(v > substr(b, 2) + 0)
    if (b ~ /^=/) exit !(v == substr(b, 2) + 0)
    exit 1
  }'
}
numchk() {
  local arm=$1 name=$2 v=${3:-none} unit=$4 b=$5 text=$6
  if within "$v" "$b"; then
    ok "$text: $name = $v $unit ($b)"; num "$arm" "$name" "$v" "$unit" PASS "$b"; return 0
  fi
  bad "$text: $name = $v $unit, needs $b"; num "$arm" "$name" "$v" "$unit" FAIL "$b"; return 1
}
numrec() { num "$1" "$2" "${3:-none}" "$4" REC -; }
delta() { awk -v a="${1:-x}" -v b="${2:-x}" 'BEGIN { if (a !~ /^-?[0-9.]+$/ || b !~ /^-?[0-9.]+$/) { print "none"; exit } printf "%d\n", b - a }'; }

# ---------------------------------------------------------- byte for byte
# clk_off — CLOCK_REALTIME minus CLOCK_MONOTONIC, in seconds. bird keeps a
# path's receive time on the monotonic clock and prints it through the
# realtime clock at the moment it answers, so a step of the realtime clock
# (the VM's time sync makes them, a few ms at a time) moves the printed time
# of a path that never changed, by exactly the change of this offset.
clk_off() { python3 -c 'import time; print("%.6f" % (time.clock_gettime(time.CLOCK_REALTIME) - time.clock_gettime(time.CLOCK_MONOTONIC)))'; }
# bfb_begin ID A... — for each address, the router's route and bird's view
# of it (every path, with the time each was received), the clocks' offset,
# and the mark T0.
bfb_begin() {
  local id=$1 a; shift
  BFB_T0[$id]=$EPOCHREALTIME
  BFB_ADDRS[$id]="$*"
  BFB_CLK[$id]=$(clk_off)
  for a in "$@"; do
    ip -n rtr route show "$a/32" > "$W/bfb-$id-$a.fib0" 2>&1
    bc rtr show route all "$a/32" > "$W/bfb-$id-$a.bird0" 2>&1
  done
}
# bfb_end ID [NHS] — nothing moved since bfb_begin ID, for each address:
#  1. the router's route is string-identical, with nexthops NHS (default
#     both nodes);
#  2. bird's route is identical line for line, and each path's receive time
#     moved by no more than the realtime clock's own step over the window,
#     within 20 ms (birdcmp.py): a path received again — a flap that healed
#     between the two snapshots — carries a new time, and fails;
#  3. the FIB monitor saw no message about it, is alive, and passed its
#     self-test;
#  4. neither consumer drove bird for it: no `announce|withdraw A ...
#     bird=enabled|disabled` and no `error A` line (already_* and holds are
#     allowed); with BFB_WRAPPER set, edge-2's check is that ExaBGP's wrapper
#     sent nothing;
#  5. neither node logged a change to withdraw or to drain for it, except one
#     change to drain on a node/address pair BFB_DRAIN_OK names ("N/ADDRESS",
#     space-separated): an arm's own drain on purpose, which must then be
#     exactly one.
# One check per address, naming the failed clauses and their evidence;
# returns 1 when any address failed.
bfb_end() {
  local id=$1 want=${2:-$E1,$E2} t0 t1 a n fails ev now nhs cnt re c4 c5 w d dw rc=0 step d2 sn=""
  t0=${BFB_T0[$id]:-}; t1=$EPOCHREALTIME
  if [ -z "$t0" ]; then bad "byte for byte over $id: the window was never opened"; return 1; fi
  # The realtime clock's step over the window, in ms ("x" when unreadable,
  # which fails clause 2 rather than passing it).
  step=$(awk -v a="${BFB_CLK[$id]:-}" -v b="$(clk_off)" 'BEGIN {
    if (a !~ /^-?[0-9]+\.[0-9]+$/ || b !~ /^-?[0-9]+\.[0-9]+$/) { print "x"; exit }
    printf "%.3f", (b - a) * 1000 }')
  awk -v s="$step" 'BEGIN { exit !(s ~ /^-?[0-9.]+$/ && (s >= 0.5 || s <= -0.5)) }' && sn=", the clock stepped $step ms"
  for a in ${BFB_ADDRS[$id]}; do
    fails="" ev=""
    now=$(ip -n rtr route show "$a/32" 2>&1); nhs=$(fib_nhs "$a")
    if [ "$now" != "$(cat "$W/bfb-$id-$a.fib0" 2>/dev/null)" ] || [ "$nhs" != "$want" ]; then
      fails+="1,"
      ev+=" 1: the route was [$(tr -s ' \t\n' ' ' < "$W/bfb-$id-$a.fib0")], is [$(tr -s ' \t\n' ' ' <<< "$now")], nexthops '$nhs', want $want;"
    fi
    bc rtr show route all "$a/32" > "$W/bfb-$id-$a.bird1" 2>&1
    if ! d2=$(python3 "$W/birdcmp.py" "$W/bfb-$id-$a.bird0" "$W/bfb-$id-$a.bird1" "$step" 20 2>&1); then
      fails+="2,"
      ev+=" 2: bird's paths changed: $(tr -s ' \t\n' ' ' <<< "$d2");"
    fi
    cnt=$(fib_count "$a" "$t0" "$t1")
    if [ "$cnt" != 0 ] || ! alive "$MON_PID" || [ "$MON_SELFTEST" != 1 ]; then
      fails+="3,"
      ev+=" 3: the monitor saw $cnt message(s) [$(fib_list "$a" "$t0" "$t1" | awk -F'\t' 'n < 4 { printf "%s%s", (n++ ? " | " : ""), $2 }')], monitor $(alive "$MON_PID" && echo alive || echo dead), self-test $([ "$MON_SELFTEST" = 1 ] && echo passed || echo failed);"
    fi
    re="^<5>(announce|withdraw) $(rx "$a") .* bird=(enabled|disabled)\$|^<3>error $(rx "$a") "
    c4=""
    for n in 1 2; do
      if [ "$n" = 2 ] && [ -n "$BFB_WRAPPER" ]; then
        cnt=$(lq_count stamped "$BFB_WRAPPER" "$t0" "$t1" '^sent=')
        [ "$cnt" = 0 ] || c4+=" ExaBGP's wrapper sent $cnt command(s): $(python3 "$W/logq.py" stamped "$BFB_WRAPPER" "$t0" "$t1" '^sent=' | cut -f2 | tr '\n' ' ')"
      else
        cnt=$(clog_count "$n" "$re" "$t0" "$t1")
        [ "$cnt" = 0 ] || c4+=" edge-$n's consumer ($cnt): $(clog "$n" "$re" "$t0" "$t1" | cut -f2 | tr '\n' ' ')"
      fi
    done
    [ -z "$c4" ] || { fails+="4,"; ev+=" 4:$c4;"; }
    c5=""
    for n in 1 2; do
      w=$(nlog_vc "$n" "$a" '*' withdraw '*' "$t0" "$t1"); d=$(nlog_vc "$n" "$a" '*' drain '*' "$t0" "$t1")
      dw=0; case " ${BFB_DRAIN_OK:-} " in *" $n/$a "*) dw=1 ;; esac
      [ "$w" = 0 ] && [ "$d" = "$dw" ] || c5+=" edge-$n logged $w change(s) to withdraw and $d to drain (want 0 and $dw)"
    done
    [ -z "$c5" ] || { fails+="5,"; ev+=" 5:$c5;"; }
    if [ -z "$fails" ]; then
      ok "byte for byte over $id ($(sd "$t0" "$t1") s$sn), $a: the router's route and bird's paths unchanged, no FIB message, no consumer action, no unplanned withdraw or drain in either node's log"
    else
      bad "byte for byte over $id, $a: clauses ${fails%,} failed:$ev"
      rc=1
    fi
  done
  return "$rc"
}

# ------------------------------------------------------- helper programs
# net_progs — the helper programs, written into $W: fibev.py (the router's
# FIB monitor log), logq.py (kapkan's slog records and the stamped logs),
# steerq.py (one /steer answer), birdcmp.py (bird's view of one route at two
# instants) and holder.py (arm I's connection holder).
net_progs() {
  cat > "$W/fibev.py" <<'PY'
"""fibev.py LOG first ADDR EXP T0 | count ADDR T0 T1 | list ADDR T0 T1 | selftest T0

Reads the router's `ip -ts monitor route` log. A message is a timestamped
line plus the indented nexthop lines under it; its time is when `ip` read the
netlink message (the container's clock, TZ=UTC). A message is about ADDR when
its destination is ADDR or ADDR/32; a leading "Deleted " and a route type
("blackhole", "local", ...) are skipped.

EXP: gone:A  the route no longer carries nexthop A (a Deleted message that
             carried A counts: the route left the FIB with A in it)
     has:A   a (non-Deleted) message whose route carries nexthop A
     absent  a Deleted message
     any     any message

  first ADDR EXP T0  EPOCH<TAB>message of the first match at or after T0; exit 1 if none
  count ADDR T0 T1   the number of messages about ADDR in [T0, T1]
  list ADDR T0 T1    those messages, EPOCH<TAB>message each
  selftest T0        exit 0 iff an add and a delete of 192.0.2.99 follow T0
"""
import datetime
import re
import sys

TYPES = ('unicast', 'local', 'broadcast', 'anycast', 'multicast', 'blackhole',
         'unreachable', 'prohibit', 'throw', 'nat', 'xresolve')


def messages(path):
    msgs, cur = [], None
    with open(path, errors='replace') as f:
        for line in f:
            line = line.rstrip('\n')
            m = re.match(r'^\[(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d+)\]\s?(.*)$', line)
            if m:
                if cur:
                    msgs.append(cur)
                ts = datetime.datetime.strptime(m.group(1)[:26], '%Y-%m-%dT%H:%M:%S.%f')
                cur = [ts.replace(tzinfo=datetime.timezone.utc).timestamp(), m.group(2)]
            elif cur is not None and line.strip():
                cur[1] += ' ' + line.strip()
    if cur:
        msgs.append(cur)
    return msgs


def deleted(x):
    return x.strip().startswith('Deleted ')


def about(text, addr):
    t = text.strip()
    if t.startswith('Deleted '):
        t = t[len('Deleted '):]
    w = t.split(' ')
    if len(w) > 1 and w[0] in TYPES:
        w = w[1:]
    return w[0] in (addr, addr + '/32')


def nhs(x):
    return set(re.findall(r'via (\d+\.\d+\.\d+\.\d+)', x))


def ok(exp, x):
    if exp == 'any':
        return True
    if exp == 'absent':
        return deleted(x)
    kind, _, a = exp.partition(':')
    if kind == 'gone':
        return (deleted(x) and a in nhs(x)) or (not deleted(x) and a not in nhs(x))
    if kind == 'has':
        return (not deleted(x)) and a in nhs(x)
    raise SystemExit('fibev.py: bad expectation ' + exp)


def epoch(s):
    return float(s.replace(',', '.'))


def main(a):
    if len(a) < 4:
        sys.stderr.write(__doc__)
        return 2
    try:
        msgs = messages(a[1])
    except OSError as e:
        sys.stderr.write('fibev.py: %s\n' % e)
        return 2
    cmd = a[2]
    if cmd == 'first' and len(a) == 6:
        addr, exp, t0 = a[3], a[4], epoch(a[5])
        for t, x in msgs:
            if t >= t0 and about(x, addr) and ok(exp, x):
                print('%.6f\t%s' % (t, x.strip()))
                return 0
        return 1
    if cmd in ('count', 'list') and len(a) == 6:
        addr, t0, t1 = a[3], epoch(a[4]), epoch(a[5])
        hits = [(t, x) for t, x in msgs if t0 <= t <= t1 and about(x, addr)]
        if cmd == 'count':
            print(len(hits))
        else:
            for t, x in hits:
                print('%.6f\t%s' % (t, x.strip()))
        return 0
    if cmd == 'selftest' and len(a) == 4:
        t0 = epoch(a[3])
        mine = [x for t, x in msgs if t >= t0 and about(x, '192.0.2.99')]
        return 0 if any(not deleted(x) for x in mine) and any(deleted(x) for x in mine) else 1
    sys.stderr.write(__doc__)
    return 2


sys.exit(main(sys.argv))
PY
  cat > "$W/logq.py" <<'PY'
"""logq.py slog FILE T0 T1 MSG [KEY=VALUE]... | logq.py stamped FILE T0 T1 REGEX

slog: kapkan's own logs, Go slog's text handler (time=... level=... msg="..."
key=value...). Each line is parsed into its keys; a quoted value is decoded
as JSON (Go's quoting agrees with it for every value compared here; on a
decode error the raw text between the quotes is kept). Prints EPOCH<TAB>line
for each record whose time is in [T0, T1], whose msg equals MSG, and whose
every named KEY has exactly VALUE (KEY=*: present, any value). slog writes
milliseconds, cut rather than rounded, so the window opens at T0's
millisecond.

stamped: files whose lines start with an epoch and one space (the consumer's
stamped output, the shims' call logs, the ExaBGP wrapper's log). Prints
EPOCH<TAB>text for each line in [T0, T1] whose text after the epoch and its
space matches REGEX (re.search).

T0 and T1 are epochs; T1 may be inf. A FILE that cannot be read is an error
(exit 2), never an empty match.
"""
import datetime
import json
import re
import sys

PAIR = re.compile(r'([A-Za-z_][\w.]*)=("(?:[^"\\]|\\.)*"|\S*)')
EPOCH = datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc)
INF = 1 << 62


def micros(s):
    s = s.strip().replace(',', '.')
    if s in ('inf', '+inf'):
        return INF
    whole, _, frac = s.partition('.')
    if not whole.isdigit() or (frac and not frac.isdigit()):
        raise ValueError('not an epoch: ' + s)
    return int(whole) * 1000000 + int((frac + '000000')[:6])


def show(us):
    return '%d.%06d' % divmod(us, 1000000)


def fields(line):
    d = {}
    for m in PAIR.finditer(line):
        k, v = m.group(1), m.group(2)
        if len(v) >= 2 and v[0] == '"' and v[-1] == '"':
            try:
                v = json.loads(v)
            except ValueError:
                v = v[1:-1]
        d.setdefault(k, v)
    return d


def record_time(v):
    t = datetime.datetime.fromisoformat(v.replace('Z', '+00:00'))
    if t.tzinfo is None:
        t = t.replace(tzinfo=datetime.timezone.utc)
    return (t - EPOCH) // datetime.timedelta(microseconds=1)


def slog(path, t0, t1, msg, want):
    lo = t0 // 1000 * 1000
    with open(path, errors='replace') as f:
        for line in f:
            line = line.rstrip('\n')
            d = fields(line)
            if d.get('msg') != msg or 'time' not in d:
                continue
            try:
                t = record_time(d['time'])
            except ValueError:
                continue
            if lo <= t <= t1 and all((k in d) if v == '*' else d.get(k) == v for k, v in want):
                print(show(t) + '\t' + line)


def stamped(path, t0, t1, rx):
    with open(path, errors='replace') as f:
        for line in f:
            line = line.rstrip('\n')
            head, _, text = line.partition(' ')
            try:
                t = micros(head)
            except ValueError:
                continue
            if t0 <= t <= t1 and rx.search(text):
                print(show(t) + '\t' + text)


def main(a):
    if len(a) < 6 or a[1] not in ('slog', 'stamped'):
        sys.stderr.write(__doc__)
        return 2
    try:
        t0, t1 = micros(a[3]), micros(a[4])
        if a[1] == 'slog':
            want = []
            for kv in a[6:]:
                k, sep, v = kv.partition('=')
                if not sep:
                    raise ValueError('not KEY=VALUE: ' + kv)
                want.append((k, v))
            slog(a[2], t0, t1, a[5], want)
        else:
            stamped(a[2], t0, t1, re.compile(a[5]))
    except (OSError, ValueError, re.error) as e:
        sys.stderr.write('logq.py: %s\n' % e)
        return 2
    return 0


sys.exit(main(sys.argv))
PY
  cat > "$W/steerq.py" <<'PY'
"""steerq.py < ANSWER -- one /steer answer (the body, a newline, the HTTP
status, as `curl -w '\n%{http_code}'` prints it) on one line:
CODE VERDICT REASON LEVEL UNTIL SINCE AT PROBE FROZEN PROBE_ERROR UNBOUND TERMINATOR
Times are epochs with six decimals. kapkan leaves empty and false fields out,
so an absent field reads as zero: '-' for a value, 0 for the level, false
for a flag; PROBE_ERROR is 'set' or '-'.
"""
import calendar
import datetime
import json
import re
import sys

raw = sys.stdin.read()
body, _, code = raw.rpartition('\n')
code = code.strip() or '000'
try:
    d = json.loads(body) if body.strip() else {}
except ValueError:
    d = {}
if not isinstance(d, dict):
    d = {}


def epoch(v):
    m = re.match(r'^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d+))?(Z|[+-]\d\d:\d\d)$', v or '')
    if not m:
        return '-'
    s = calendar.timegm(datetime.datetime.strptime(m.group(1), '%Y-%m-%dT%H:%M:%S').timetuple())
    if m.group(3) != 'Z':
        off = int(m.group(3)[1:3]) * 3600 + int(m.group(3)[4:6]) * 60
        s = s - off if m.group(3)[0] == '+' else s + off
    return '%d.%s' % (s, ((m.group(2) or '') + '000000')[:6])


def tok(v):
    if v is None or v == '':
        return '-'
    return re.sub(r'\s+', '_', str(v))


hd = d.get('hold_down') or {}
inp = d.get('inputs') or {}
rep = inp.get('report') or {}
trg = inp.get('triggers') or {}
print(code, tok(d.get('verdict')), tok(d.get('reason')), tok(hd.get('level', 0)),
      epoch(hd.get('until')), epoch(d.get('since')), epoch(d.get('at')),
      tok(inp.get('probe')), 'true' if rep.get('frozen') else 'false',
      'set' if rep.get('probe_error') else '-', 'true' if trg.get('unbound') else 'false',
      tok(rep.get('terminator')))
PY
  cat > "$W/birdcmp.py" <<'PY'
"""birdcmp.py BEFORE AFTER STEP_MS TOL_MS -- bird's view of one route at two
instants (`birdc show route all A/32`): exit 0 when every line is identical
once each path's receive time `[PROTO HH:MM:SS.mmm]` is set aside, and each
path's receive time moved by the realtime clock's own step over the window
(STEP_MS) within TOL_MS; otherwise exit 1 with the evidence on stdout. bird
keeps a path's receive time on the monotonic clock and prints it through the
realtime clock, so a clock step moves the printed time of a path that never
changed by exactly that step, while a path received again carries a new time.
"""
import difflib
import re
import sys

TS = re.compile(r'\[(\S+) (\d\d):(\d\d):(\d\d)(?:\.(\d+))?\]')


def load(path):
    times = []

    def cut(m):
        t = int(m.group(2)) * 3600 + int(m.group(3)) * 60 + int(m.group(4)) + float('0.' + (m.group(5) or '0'))
        times.append((m.group(1), t))
        return '[%s]' % m.group(1)
    with open(path) as f:
        lines = [TS.sub(cut, line.rstrip('\n')) for line in f]
    return lines, times


def main(argv):
    try:
        step, tol = float(argv[3]) / 1000, float(argv[4]) / 1000
    except ValueError:
        print("the realtime clock's step over the window could not be read")
        return 1
    a, ta = load(argv[1])
    b, tb = load(argv[2])
    if a != b or len(ta) != len(tb):
        diff = [' '.join(x.split()) for x in difflib.unified_diff(a, b, n=0, lineterm='')
                if x[:1] in '-+' and x[:3] not in ('---', '+++')]
        print('the paths changed: %s' % ' | '.join(diff[:4]))
        return 1
    out = []
    for (proto, x), (_, y) in zip(ta, tb):
        d = y - x
        if d > 43200:
            d -= 86400
        elif d < -43200:
            d += 86400
        if abs(d - step) > tol:
            out.append('%s received again: its receive time moved %+.1f ms, the clock stepped %+.1f ms'
                       % (proto, d * 1000, step * 1000))
    if out:
        print('; '.join(out))
        return 1
    return 0


sys.exit(main(sys.argv))
PY
  cat > "$W/holder.py" <<'PY'
"""holder.py ADDR PORT N SECS BIND -- fill a TLS listener's connections and hold it full.

Each holder connects from BIND and sends the first six bytes of a TLS
record: a handshake record announcing 512 bytes, then the ClientHello type
byte. nginx starts the handshake and waits for the rest, so the connection is
busy, never idle: nginx cannot close it to make room, as it closes idle ones
when its worker_connections run out. Opens N; then, in rounds 0.3 s apart,
re-opens the ones nginx closed, until a whole round of re-opens is closed
again (nginx is full) or 12 rounds pass, and prints `full live=L rounds=...`.
Then, for SECS seconds, re-opens whatever is closed every 0.5 s (R in all),
closes everything and prints `done live=L2 reopened=R`.
"""
import select
import socket
import sys
import time

addr, port, n, secs, bind = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), float(sys.argv[4]), sys.argv[5]
PARTIAL = b"\x16\x03\x01\x02\x00\x01"
failed = 0


def opener():
    s = socket.create_connection((addr, port), timeout=3, source_address=(bind, 0))
    s.sendall(PARTIAL)
    return s


def closed(s):
    if s is None:
        return True
    p = select.poll()
    p.register(s, select.POLLIN)
    if not p.poll(0):
        return False
    try:
        return s.recv(1, socket.MSG_PEEK) == b""
    except OSError:
        return True


def reopen(socks, i):
    global failed
    if socks[i] is not None:
        socks[i].close()
        socks[i] = None
    try:
        socks[i] = opener()
        return True
    except OSError:
        failed += 1
        return False


socks = []
t0 = time.time()
for _ in range(n):
    try:
        socks.append(opener())
    except OSError:
        socks.append(None)
        failed += 1
print('opened=%d connect_failed=%d ms=%.0f' % (sum(s is not None for s in socks), failed, (time.time() - t0) * 1000), flush=True)
rounds = []
for rnd in range(12):
    time.sleep(0.3)
    dead = [i for i, s in enumerate(socks) if closed(s)]
    if not dead:
        rounds.append((rnd, 0, 0))
        break
    for i in dead:
        reopen(socks, i)
    time.sleep(0.3)
    again = sum(1 for i in dead if closed(socks[i]))
    rounds.append((rnd, len(dead), again))
    if again == len(dead):
        break
time.sleep(0.5)
live = sum(1 for s in socks if not closed(s))
print('full live=%d rounds=%s connect_failed=%d' % (live, ','.join('%d:%d:%d' % r for r in rounds), failed), flush=True)
end = time.time() + secs
reopened = 0
while time.time() < end:
    time.sleep(0.5)
    for i, s in enumerate(socks):
        if closed(s) and reopen(socks, i):
            reopened += 1
live = sum(1 for s in socks if not closed(s))
for s in socks:
    if s is not None:
        s.close()
print('done live=%d reopened=%d' % (live, reopened), flush=True)
PY
}

# ================================================================ services, brain, nodes
# Functions only: setup (at the end of the script) calls them in order.

# tok NAME — the bearer token behind a brain token name.
# from edge-e6-anycast.sh (E6.9), unchanged
tok() { case $1 in op) echo optok;; a1) echo a1tok;; a2) echo a2tok;; *) echo "$1";; esac; }

# hosts_drop NAME removes NAME's lines from /etc/hosts in place — the file is
# a Docker bind mount, so `sed -i` (a rename over it) fails silently.
# from edge-e6-anycast.sh (E6.9), unchanged
hosts_drop() { local tmp; tmp=$(grep -v " $1\$" /etc/hosts); printf '%s\n' "$tmp" > /etc/hosts; }
# hosts_add LINE appends LINE unless it is there, and remembers it in
# HOSTS_ADDED for cleanup; hosts_drop_line LINE removes exactly that line, so
# a line of Docker's own that ends in the same name stays.
hosts_add() { grep -qxF -- "$1" /etc/hosts && return 0; printf '%s\n' "$1" >> /etc/hosts; HOSTS_ADDED+=("$1"); }
hosts_drop_line() { local tmp; tmp=$(grep -vxF -- "$1" /etc/hosts); printf '%s\n' "$tmp" > /etc/hosts; }

# alive PID — the process exists and is not a zombie (a zombie's /proc entry
# outlives it until its parent reaps it, and `kill -0` succeeds on it).
alive() {
  local s
  [ -n "${1:-}" ] || return 1
  s=$(sed -n 's/^.*) \(.\).*/\1/p' "/proc/$1/stat" 2>/dev/null)
  [ -n "$s" ] && [ "$s" != Z ] && [ "$s" != X ]
}
# stopped PID — the process is stopped (SIGSTOP).
stopped() { [ "$(sed -n 's/^.*) \(.\).*/\1/p' "/proc/$1/stat" 2>/dev/null)" = T ]; }

# jt EXPR — EXPR, a Python expression, on the JSON on stdin (d); ep(TIME) turns
# an RFC 3339 time into epoch seconds (0 for an empty one). Prints booleans as
# true/false, lists and objects as compact JSON, None and any error as an
# empty line — so a missing field reads as nothing, never as a value.
jt() {
  python3 -c '
import datetime, json, re, sys
def ep(s):
    if not s:
        return 0.0
    m = re.match(r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(\.\d+)?(Z|[+-]\d\d:\d\d)$", str(s))
    if not m:
        raise ValueError(s)
    frac = (m.group(2) or ".0")[1:7].ljust(6, "0")
    tz = "+00:00" if m.group(3) == "Z" else m.group(3)
    return datetime.datetime.fromisoformat(m.group(1) + "." + frac + tz).timestamp()
try:
    d = json.load(sys.stdin)
except Exception:
    d = {}
try:
    v = eval(sys.argv[1], {"d": d, "ep": ep})
except Exception:
    v = None
if isinstance(v, bool):
    print(str(v).lower())
elif v is None:
    print("")
elif isinstance(v, (dict, list)):
    print(json.dumps(v, separators=(",", ":"), sort_keys=True))
elif isinstance(v, float):
    print("%.6f" % v)
else:
    print(v)
' "$1" 2>/dev/null
}

# ---------------------------------------------------------------- the origin
# origin.py echoes the headers kapkan sets.
# from edge-e6-anycast.sh (E6.9), changed: written into $W, and its server
# class binds without socket.getfqdn (HTTPServer's server_bind looks the
# host's name up, and with no resolver behind it a start can stall for
# seconds, longer than a restore waits)
origin_write() {
  cat > "$W/origin.py" <<'PY'
import http.server, json, socketserver
class H(http.server.BaseHTTPRequestHandler):
    def _answer(self):
        body = json.dumps({"path": self.path, "zone": self.headers.get("X-Kapkan-Zone", ""), "mark": self.headers.get("X-Kapkan-Mark", "")}).encode()
        with open("/tmp/origin.log", "a") as f:
            f.write(body.decode() + "\n")
        self.send_response(200); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(body)))
        self.end_headers(); self.wfile.write(body)
    def do_GET(self): self._answer()
    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        if n: self.rfile.read(n)
        self._answer()
    def log_message(self, *a): pass
class S(http.server.ThreadingHTTPServer):
    def server_bind(self):
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = "origin", 8081
S(("0.0.0.0", 8081), H).serve_forever()
PY
}
origin_up() { grep -q '"path"' <<< "$(ip netns exec cli curl -s -m1 "http://$ORIGIN:8081/" 2>/dev/null)"; }
# origin_start — start the origin and wait up to 15 s for it to answer (no
# PASS/FAIL line: the caller counts). MAIN shell only.
origin_start() {
  local i
  ip netns exec origin python3 "$W/origin.py" &
  for i in $(seq 1 75); do origin_up && return 0; sleep 0.2; done
  return 1
}
# e2_origin_off / e2_origin_on — stop the origin, start it again, each waited
# for and asserted.
# from edge-e6-anycast.sh (E6.9), changed: the origin is $W/origin.py, and
# the start waits up to 15 s, not 5 (a start under load takes longer)
e2_origin_off() {
  local i got=""
  pkill -f "^python3 $W/origin\.py"
  for i in $(seq 1 25); do if [ "$(ip netns exec cli curl -s -o /dev/null -w '%{http_code}' -m1 "http://$ORIGIN:8081/" 2>/dev/null)" = "000" ]; then got=yes; break; fi; sleep 0.2; done
  if [ -n "$got" ]; then ok "the origin is stopped: $ORIGIN:8081 refuses"; else bad "the origin still answers after it was stopped"; fi
}
e2_origin_on() {
  local i got=""
  ip netns exec origin python3 "$W/origin.py" &
  for i in $(seq 1 75); do if origin_up; then got=yes; break; fi; sleep 0.2; done
  if [ -n "$got" ]; then ok "the origin is back and answers directly"; else bad "the origin did not come back"; fi
}

# ---------------------------------------------------------------- Pebble
# A real ACME CA that validates HTTP-01 through the router: shop.test resolves
# to 198.51.100.7, so a validation goes wherever rtr routes it.
# from edge-e6-anycast.sh (E6.9), changed: a function, which also fetches the
# root the clients trust once the CA is up
pebble_start() {
  local i
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 \
    -keyout /tmp/pebble.key -out /tmp/pebble.crt -subj "/CN=pebble" \
    -addext "subjectAltName=IP:$CA" >/dev/null 2>&1
  cat > /tmp/pebble.json <<JSON
{ "pebble": { "listenAddress": "0.0.0.0:14000", "managementListenAddress": "0.0.0.0:15000",
  "certificate": "/tmp/pebble.crt", "privateKey": "/tmp/pebble.key",
  "httpPort": 80, "tlsPort": 443, "ocspResponderURL": "", "externalAccountBindingRequired": false } }
JSON
  PEBBLE_VA_NOSLEEP=1 PEBBLE_WFE_NONCEREJECT=0 ip netns exec ca "$PEBBLE" -config /tmp/pebble.json -strict=false >/tmp/pebble.log 2>&1 &
  for i in $(seq 1 30); do ip netns exec edge1 curl -sk -m1 "https://$CA:14000/dir" >/dev/null 2>&1 && break; sleep 0.3; done
  if grep -q newOrder <<< "$(ip netns exec edge1 curl -sk -m2 "https://$CA:14000/dir")"; then
    ok "Pebble directory is up"
  else
    bad "Pebble not answering (see /tmp/pebble.log)"; return 1
  fi
  ip netns exec cli curl -sk -m3 "https://$CA:15000/roots/0" > /tmp/pebble-root.crt 2>/dev/null
  if grep -q 'BEGIN CERTIFICATE' /tmp/pebble-root.crt; then
    ok "fetched Pebble's root for the clients"
  else
    bad "could not fetch Pebble's root"; return 1
  fi
}

# ---------------------------------------------------------------- ClickHouse
# Beside the brain, on the brain netns' loopback, for arm P's events.
# from edge-e6.sh (E6), changed: it runs in the brain netns, where the brain
# reaches it at 127.0.0.1:8123
ch_conf() {
  mkdir -p /tmp/ch
  cat > /tmp/ch.xml <<'XML'
<clickhouse>
  <logger><level>warning</level><console>true</console></logger>
  <listen_host>127.0.0.1</listen_host>
  <http_port>8123</http_port>
  <tcp_port>9000</tcp_port>
  <path>/tmp/ch/</path>
  <tmp_path>/tmp/ch/tmp/</tmp_path>
  <user_files_path>/tmp/ch/user_files/</user_files_path>
  <format_schema_path>/tmp/ch/format_schemas/</format_schema_path>
  <mark_cache_size>134217728</mark_cache_size>
  <max_server_memory_usage_to_ram_ratio>0.5</max_server_memory_usage_to_ram_ratio>
  <users>
    <default>
      <password></password>
      <networks><ip>::1</ip><ip>127.0.0.1</ip></networks>
      <profile>default</profile>
      <quota>default</quota>
      <access_management>1</access_management>
    </default>
  </users>
  <profiles><default></default></profiles>
  <quotas><default></default></quotas>
</clickhouse>
XML
}
start_ch() { ip netns exec brain "$CLICKHOUSE" server --config-file=/tmp/ch.xml >>/tmp/clickhouse.log 2>&1 & }
stop_ch() { local i; pkill -f "^$CLICKHOUSE server" 2>/dev/null; for i in $(seq 1 50); do pgrep -f "^$CLICKHOUSE server" >/dev/null || return 0; sleep 0.2; done; pkill -9 -f "^$CLICKHOUSE server" 2>/dev/null; }
# chq QUERY -> the query's answer (TSV), through ClickHouse's HTTP port;
# chq_code QUERY -> the HTTP code of the statement.
chq() { ip netns exec brain curl -s -m10 'http://127.0.0.1:8123/' --data-binary "$1" 2>/dev/null; }
chq_code() { ip netns exec brain curl -s -o /dev/null -w '%{http_code}' -m10 'http://127.0.0.1:8123/' --data-binary "$1" 2>/dev/null; }
wait_ch() { local i; for i in $(seq 1 100); do [ "$(chq 'SELECT 1')" = "1" ] && return 0; sleep 0.3; done; return 1; }

# ---------------------------------------------------------------- the brain
# extra_files — the zone's extra directives: the node-attribution header (an
# operator's debugging trick through the zone's one escape hatch, never a
# product header; it rides every status nginx sends, `always`), the same with
# one more header (a change that makes both nodes re-render), and a file nginx
# refuses.
extra_files() {
  cat > "$EXTRA" <<'CONF'
add_header X-Kapkan-Node $hostname always;
CONF
  cat > "$EXTRA2" <<'CONF'
add_header X-Kapkan-Node $hostname always;
add_header X-E7 render always;
CONF
  echo 'this is not nginx;' > "$EXTRA_BROKEN"
}
# zones_yaml renders /tmp/zones.yaml from ZONE_* (S0: challenge off, no
# hostgroup, the attribution header). At S0 the output is E6.9's, byte for
# byte.
# from edge-e6-anycast.sh (E6.9), changed: three more inputs for arm H —
# ZONE_CHALLENGE=auto turns on the zone-wide challenge at 10 rps (edge-e4.sh's
# syntax), ZONE_HG=pop-b places the shared zone on edge-2 alone, ZONE_EXTRA
# names its extra file
zones_yaml() {
  {
    echo "zones:"
    echo "  - name: $ZONE"
    [ -n "$ZONE_HG" ] && echo "    hostgroup: $ZONE_HG"
    echo "    origins: [\"$ORIGIN:8081\"]"
    echo "    tls: { min_version: \"1.2\", h3: true }"
    echo "    acme: { directory: \"https://$CA:14000/dir\" }"
    echo "    extra_directives_file: \"$ZONE_EXTRA\""
    echo "    policy:"
    echo "      mode: decide"
    echo "      failure_mode: open"
    echo "      challenge: $ZONE_CHALLENGE"
    if [ "$ZONE_CHALLENGE" = auto ]; then
      echo "      challenge_options: { dry_run: false, difficulty: 12, cookie_ttl_seconds: 300, auto: { zone_rps: 10, hold_seconds: 30 } }"
    else
      echo "      challenge_options: { dry_run: false, difficulty: 12, cookie_ttl_seconds: 300 }"
    fi
    echo "      rate: { rps: $ZONE_RPS }"
    echo "  - name: $ZONEB"
    echo "    hostgroup: pop-b"
    echo "    origins: [\"$ORIGIN:8081\"]"
    echo "    acme: { directory: \"https://$CA:14000/dir\" }"
    [ -n "$ZONEB_EXTRA" ] && echo "    extra_directives_file: \"$ZONEB_EXTRA\""
    echo "    policy: { mode: decide, failure_mode: open, challenge: off, rate: { rps: 1000 } }"
  } > /tmp/zones.yaml
}
# zones_s0 — ZONE_* back to S0's values.
zones_s0() { ZONE_CHALLENGE=off; ZONE_HG=""; ZONE_EXTRA=$EXTRA; ZONE_RPS=1000; ZONEB_EXTRA=""; }
# brain_yaml — one bound agent token per node, two hostgroups.
# from edge-e6-anycast.sh (E6.9), changed: with ClickHouse on (CH_ON=1) it
# ends with the storage block, so the brain records its edge events
brain_yaml() {
cat > /tmp/brain.yaml <<YAML
dry_run: false
listen: { netflow: "127.0.0.1:2055" }
sampling: { default_rate: 1000 }
networks: ["203.0.113.0/24", "10.0.0.0/8", "198.51.100.0/24"]
thresholds: { pps: 80000, mbps: 1000, flows_per_sec: 35000 }
ban: { ttl_seconds: 600, unban_hysteresis_seconds: 60, max_active_bans: 50 }
bgp:
  local_asn: 65010
  router_id: "10.0.0.1"
  next_hop: "192.0.2.1"
  community: "65010:666"
  neighbors: [{ address: "127.0.0.2", remote_asn: 65000 }]
hostgroups:
  - { name: pop-a, networks: ["$E1/32"] }
  - { name: pop-b, networks: ["$E2/32"] }
api:
  listen: "$BRAIN:8080"
  tokens:
    - { name: op, token_env: KAPKAN_OP, role: operator }
    - { name: a1, token_env: KAPKAN_A1, role: agent, node: edge-1 }
    - { name: a2, token_env: KAPKAN_A2, role: agent, node: edge-2 }
edge:
  zones_file: /tmp/zones.yaml
  state_file: /tmp/edge-state.json
  stale_after_seconds: $STALE
  nodes:
    - { name: edge-1, hostgroups: [pop-a, global] }
    - { name: edge-2, hostgroups: [pop-b, global] }
YAML
  if [ "$CH_ON" = 1 ]; then
    cat >> /tmp/brain.yaml <<'YAML'
storage:
  clickhouse: { url: "http://127.0.0.1:8123", database: kapkan, ttl_days: 1, flush_interval_seconds: 1, batch_size: 50, queue_size: 50, traffic_interval_seconds: 10 }
YAML
  fi
}
# start_brain — MAIN shell only.
# from edge-e6-anycast.sh (E6.9), changed: it records when it ran (BRAIN_T0:
# arm P waits for the brain's advice to settle)
start_brain() {
  local i
  ip netns exec brain "$KAPKAN" -config /tmp/brain.yaml -log-format text -log-level info -pid-file /tmp/brain.pid >>/tmp/brain.log 2>&1 &
  BRAIN_T0=$EPOCHREALTIME
  for i in $(seq 1 40); do ip netns exec cli curl -s -m1 http://$BRAIN:8080/healthz >/dev/null 2>&1 && break; sleep 0.3; done
}
# The brain's control and API: kill_brain, reload_brain, check_config, api,
# code, jx, node_f, inv_f, zst, lever, etag, doc, wait_eq, wait_ne.
# from edge-e6-anycast.sh (E6.9), unchanged
kill_brain() { kill "$(cat /tmp/brain.pid 2>/dev/null)" 2>/dev/null; for i in $(seq 1 30); do ip netns exec cli curl -s -m1 "http://$BRAIN:8080/healthz" >/dev/null 2>&1 || return 0; sleep 0.2; done; return 1; }
reload_brain() { ip netns exec brain "$KAPKAN" -s reload -pid-file /tmp/brain.pid >/dev/null 2>&1; sleep 1; }
check_config() { "$KAPKAN" -check-config /tmp/brain.yaml > /tmp/check.out 2>&1; echo $?; }
api()  { local t=$1 u=$2; shift 2; ip netns exec cli curl -s -m5 -H "Authorization: Bearer $(tok "$t")" "$@" "$u" 2>/dev/null; }
code() { local t=$1 m=$2 u=$3 b=${4:-}; ip netns exec cli curl -s -o /dev/null -w '%{http_code}' -m5 -X "$m" -H "Authorization: Bearer $(tok "$t")" -H 'Content-Type: application/json' ${b:+-d "$b"} "$u" 2>/dev/null; }
jx() { python3 -c "
import json,sys
try: d=json.load(sys.stdin)
except Exception: d={}
try: v=eval(sys.argv[1], {}, {'d': d, 'len': len, 'sorted': sorted, 'set': set, 'str': str, 'int': int, 'float': float, 'any': any, 'all': all, 'sum': sum})
except Exception: v=''
print(v if not isinstance(v,bool) else str(v).lower())" "$1" 2>/dev/null; }
node_f() { api op "$B/edge/nodes" | jx "(lambda n: $2)(([n for n in d.get('nodes',[]) if n.get('name')=='$1']+[{}])[0])"; }
inv_f()  { api op "$B/edge/nodes" | jx "$1"; }
zst()    { api op "$B/edge/zones/status" | jx "(lambda z: $2)(([z for z in d.get('zones',[]) if z.get('zone')=='$1']+[{}])[0])"; }
lever()  { code op "$1" "$B/edge/zones/$2/challenge" "${3:-}"; }
# etag TOKEN NODE -> the ETag of that node's document, unquoted; doc -> its body
etag()   { ip netns exec cli curl -s -o /dev/null -D - -m5 -H "Authorization: Bearer $(tok "$1")" "$B/edge/zones?node=$2" 2>/dev/null | grep -i '^etag:' | awk '{print $2}' | tr -d '\r"'; }
doc()    { api "$1" "$B/edge/zones?node=$2"; }
wait_eq() { local n=$(( $1 * 5 )) want=$2 i; shift 2; for i in $(seq 1 "$n"); do [ "$("$@")" = "$want" ] && return 0; sleep 0.2; done; return 1; }
wait_ne() { local n=$(( $1 * 5 )) not=$2 i; shift 2; for i in $(seq 1 "$n"); do [ "$("$@")" != "$not" ] && return 0; sleep 0.2; done; return 1; }
brain_up() { ip netns exec cli curl -s -m1 "http://$BRAIN:8080/healthz" >/dev/null 2>&1; }
# inv_node NAME EXPR — EXPR on the inventory's node NAME (n; {} when absent),
# with jt's ep(); inv_now EXPR — EXPR on the whole inventory.
inv_node() { api op "$B/edge/nodes" | jt "(lambda n: $2)(([x for x in d.get('nodes', []) if x.get('name') == '$1'] + [{}])[0])"; }
inv_now() { api op "$B/edge/nodes" | jt "$1"; }
# no_lever — the brain holds no lever on the shared zone. The zone must be
# found, so an answer without it (the brain down) reads as false, never true.
no_lever() { [ "$(zst "$ZONE" "z.get('zone') == '$ZONE' and z.get('override') is None")" = true ]; }
# events KIND NODE FROM TO — the brain's edge events of KIND (of NODE, unless
# empty) between two epochs, as the API's JSON (newest first). The API takes
# RFC 3339 times and stores whole seconds: FROM is rounded down, TO up.
events() {
  local q
  q="kind=$1&from=$(date -u -d "@${3%.*}" +%FT%TZ)&to=$(date -u -d "@$(( ${4%.*} + 1 ))" +%FT%TZ)"
  [ -n "$2" ] && q="$q&node=$2"
  api op "$B/edge/events?$q"
}

# ---------------------------------------------------------------- nginx
# nginx_conf N — the node's main nginx.conf.
# from edge-e6-anycast.sh (E6.9), changed: node_nginx's configuration half,
# with the error log at `info` (arm Q asserts nothing above it) and 512
# worker_connections (arm I fills them)
nginx_conf() {
  cat > "/tmp/edge$1-nginx.conf" <<CONF
daemon off;
user www-data;
worker_processes 1;
pid /tmp/edge$1-nginx.pid;
error_log /tmp/edge$1-nginx-error.log info;
events { worker_connections 512; }
http {
  access_log off;
  include /var/lib/kapkan-edge$1/conf/live/*.conf;
}
CONF
}
# nginx_start N — MAIN shell only (never inside $( ), a pipeline or ( )):
# `ip netns exec` execs `unshare -u`, which execs sh, which execs nginx, so
# NGINX_PID[N]=$! is the master itself — a child of this shell, which reaps
# it. unshare -u gives nginx a UTS namespace of its own, so its $hostname
# (read once at start) names this node.
# from edge-e6-anycast.sh (E6.9), changed: node_nginx's start half, which
# records the master's pid (arm D kills the master alone)
nginx_start() {
  mkdir -p "/var/lib/kapkan-edge$1/conf"
  ip netns exec "edge$1" unshare -u sh -c "hostname edge-$1; exec nginx -c /tmp/edge$1-nginx.conf" >>"/tmp/edge$1-nginx.log" 2>&1 &
  NGINX_PID[$1]=$!
}
# nginx_pids N — every nginx process in the node's netns, master and workers.
nginx_pids() { local p; for p in $(ip netns pids "edge$1" 2>/dev/null); do [ "$(cat "/proc/$p/comm" 2>/dev/null)" = nginx ] && alive "$p" && echo "$p"; done; }
# nginx_kill N — SIGKILL to every nginx process of the node (a master killed
# alone leaves its workers serving), wait until none is left, reap the master.
nginx_kill() {
  local i
  # shellcheck disable=SC2046 # one pid per word
  kill -9 $(nginx_pids "$1") 2>/dev/null
  for i in $(seq 1 30); do [ -z "$(nginx_pids "$1")" ] && break; sleep 0.1; done
  [ -n "${NGINX_PID[$1]}" ] && wait "${NGINX_PID[$1]}" 2>/dev/null
  NGINX_PID[$1]=""
}
# shellcheck disable=SC2046 # one pid per word
nginx_freeze() { kill -STOP $(nginx_pids "$1") 2>/dev/null; }
# shellcheck disable=SC2046 # one pid per word
nginx_thaw() { kill -CONT $(nginx_pids "$1") 2>/dev/null; }
# wait_nginx N — nginx up WITH its pid file written: kapkan edge's first apply
# signals the pid in terminator.pid_file, and an unwritten one is an error it
# retries only a minute later.
# from edge-e6-anycast.sh (E6.9), unchanged
wait_nginx() { local n=$1 i p; for i in $(seq 1 100); do p=$(cat "/tmp/edge$n-nginx.pid" 2>/dev/null); [ -n "$p" ] && kill -0 "$p" 2>/dev/null && return 0; sleep 0.1; done; return 1; }
# listen443 N — the node's kernel lists a TCP listener on :443 (state 0A).
listen443() { ip netns exec "edge$1" sh -c 'grep -qE "^ *[0-9]+: [0-9A-F]+:01BB [0-9A-F]+:[0-9A-F]+ 0A " /proc/net/tcp /proc/net/tcp6'; }
# wait_listen N 0|1 SECS — poll listen443 every 20 ms until it reads 0 (no
# listener) or 1; print the epoch it was first seen so, or nothing (rc 1).
wait_listen() {
  local i want=$2 now
  for i in $(seq 1 $(( $3 * 50 ))); do
    if listen443 "$1"; then now=1; else now=0; fi
    [ "$now" = "$want" ] && { echo "$EPOCHREALTIME"; return 0; }
    sleep 0.02
  done
  return 1
}

# ---------------------------------------------------------------- kapkan edge
# edge_yaml N VARIANT — /tmp/edgeN.yaml. Variants: s0; off (steering
# disabled, arm A); r (edge-2, arm R: ExaBGP's reader name and the first
# address alone).
# from edge-e6-anycast.sh (E6.9), changed: the steering block, spelled out
# with the shipped defaults so a default that changes later cannot move the
# arms' bounds, and the directories derived from N
edge_yaml() {
  local en=true vips="[$VIP1, $VIP2]" cons=""
  case $2 in
    s0) ;;
    off) en=false ;;
    r) vips="[$VIP1]"; cons="exabgp-steer" ;;
    *) bad "edge_yaml: no variant '$2'"; return 1 ;;
  esac
  {
    cat <<YAML
dry_run: false
controller: { url: "http://$BRAIN:8080", token_env: KAPKAN_EDGE_TOKEN, name: edge-$1, report_interval_seconds: 1 }
state_dir: /var/lib/kapkan-edge$1
sockets_dir: /run/kapkan-edge$1
socket_group: www-data
terminator: { binary: nginx, main_conf: /tmp/edge$1-nginx.conf, reload: signal, pid_file: /tmp/edge$1-nginx.pid }
acme: { contact: ["mailto:lab@example.test"] }
quic: { h3: auto, retry: true }
omit_catch_all: false
status_listen: 127.0.0.1:910$1
steering:
  enabled: $en
  interval_seconds: 1
  fail_after: 3
  fail_window: 5
  recover_after: 10
  hold_down: { min_seconds: 10, max_seconds: 60 }
YAML
    [ -n "$cons" ] && echo "  consumer: $cons"
    echo "  vips: $vips"
  } > "/tmp/edge$1.yaml"
  EDGE_YAML[$1]=$2
}
# ns_of, ip_of, tok_of: a node's netns, unicast address and token.
# from edge-e6-anycast.sh (E6.9), unchanged
ns_of()  { [ "$1" = "1" ] && echo edge1 || echo edge2; }
ip_of()  { [ "$1" = "1" ] && echo $E1 || echo $E2; }
tok_of() { [ "$1" = "1" ] && echo a1tok || echo a2tok; }
# kedge N ARGS… — a `kapkan edge` command against node N's edge.yaml, inside
# its netns (where -s, -steer and -wait reach 127.0.0.1:910N).
kedge() { local n=$1; shift; ip netns exec "edge$n" "$KAPKAN" edge -config "/tmp/edge$n.yaml" "$@"; }
# edge_check N — `kapkan edge -check` passes on node N's edge.yaml: exit 0 and
# its "is valid" line (both streams kept in $W/check-N.out).
edge_check() {
  kedge "$1" -check > "$W/check-$1.out" 2>&1 &&
    grep -q "^kapkan edge: /tmp/edge$1\.yaml is valid (node edge-$1, " "$W/check-$1.out"
}
# edge_start N [BINARY] — MAIN shell only: `ip netns exec` execs kapkan, so
# EDGE_PID[N]=$! is the daemon. The running variant is the yaml's.
# from edge-e6-anycast.sh (E6.9), changed: start_edge renamed, the binary
# can be another (arm F's swap), and the pid and variant are recorded
edge_start() {
  KAPKAN_EDGE_TOKEN=$(tok_of "$1") SSL_CERT_FILE=/tmp/pebble.crt \
    ip netns exec "edge$1" "${2:-$KAPKAN}" edge -config "/tmp/edge$1.yaml" -log-format text -log-level info >>"/tmp/edge$1.log" 2>&1 &
  EDGE_PID[$1]=$!
  EDGE_VARIANT[$1]=${EDGE_YAML[$1]}
}
# edge_kill N [SIG=KILL] — signal kapkan edge (and CONT it, so a stopped one
# acts on a TERM), wait up to 10 s for it to exit, then reap it. One that
# outlives the 10 s is a finding, killed.
edge_kill() {
  local p=${EDGE_PID[$1]:-} i
  [ -n "$p" ] || return 0
  kill -"${2:-KILL}" "$p" 2>/dev/null; kill -CONT "$p" 2>/dev/null
  for i in $(seq 1 100); do alive "$p" || break; sleep 0.1; done
  if alive "$p"; then
    bad "kapkan edge on edge-$1 did not exit within 10 s of SIG${2:-KILL}; killed"
    kill -9 "$p" 2>/dev/null
  fi
  wait "$p" 2>/dev/null
  EDGE_PID[$1]=""
}
edge_stop() { kill -STOP "${EDGE_PID[$1]}"; }
edge_cont() { kill -CONT "${EDGE_PID[$1]}"; }
edge_alive() { alive "${EDGE_PID[$1]:-}"; }

# The node's own status: sfield, hcode, nmetric, wait_healthy and settle.
# from edge-e6-anycast.sh (E6.9), unchanged
sfield()  { ip netns exec "$(ns_of "$1")" curl -s -m2 "http://127.0.0.1:910$1/healthz" 2>/dev/null | jx "d.get('$2','')"; }
hcode()   { ip netns exec "$(ns_of "$1")" curl -s -o /dev/null -w '%{http_code}' -m2 "http://127.0.0.1:910$1/healthz" 2>/dev/null; }
nmetric() { ip netns exec "$(ns_of "$1")" curl -s -m2 "http://127.0.0.1:910$1/metrics" 2>/dev/null | grep -F "$2" | awk '{s+=$NF} END {print s+0}'; }
wait_healthy() { wait_eq "$2" true sfield "$1" healthy; }
settle() { local i g; for i in $(seq 1 30); do g=$(sfield "$1" generation); sleep 2; [ "$(sfield "$1" generation)" = "$g" ] && [ "$(sfield "$1" converged)" = "true" ] && return 0; done; return 1; }
# installs N — node N's install count: its `configuration installed` records.
installs() { nlog_count "$1" 0 inf 'configuration installed'; }
# hz N EXPR — EXPR (jt) on node N's /healthz (which stamps nothing: read it freely).
hz() { ip netns exec "edge$1" curl -s -m2 "http://127.0.0.1:910$1/healthz" 2>/dev/null | jt "$2"; }

# The rig's reads of GET /steer always name a reader that is not the speaker
# (e7rig, in dry mode), so neither the node's report nor -wait ever takes one
# for the consumer. steer_get N A prints the one-line JSON answer, an empty
# line and the HTTP code; steer_read N A sets SR_CODE and SR_BODY from it;
# steer_f N A EXPR is jt's EXPR on the answer.
steer_get() { ip netns exec "edge$1" curl -s -m2 -w '\n%{http_code}' "http://127.0.0.1:910$1/steer?vip=$2&consumer=e7rig&dry=1" 2>/dev/null; }
steer_read() { local r; r=$(steer_get "$1" "$2"); SR_CODE=${r##*$'\n'}; SR_BODY=${r%%$'\n'*}; }
steer_f() { steer_read "$1" "$2"; jt "$3" <<< "$SR_BODY"; }
# steer_is N A CODE VERDICT REASON — one read answers exactly that.
steer_is() { steer_read "$1" "$2"; [ "$SR_CODE" = "$3" ] && [ "$(jt "d.get('verdict', '') + ' ' + d.get('reason', '')" <<< "$SR_BODY")" = "$4 $5" ]; }
# ntrans N TO — the sum over every kapkan_edge_steer_transitions_total series
# of node N whose labels say to="TO" (labels print in name order: reason, to,
# vip). Prints nothing when /metrics does not answer, so a dead node never
# reads as a counter at zero.
ntrans() {
  local m
  m=$(ip netns exec "edge$1" curl -sf -m2 "http://127.0.0.1:910$1/metrics" 2>/dev/null) || return 1
  grep '^kapkan_edge_steer_transitions_total{' <<< "$m" | grep -F "to=\"$2\"" | awk '{s+=$NF} END {print s+0}'
}
# nout N — the withdraw and drain transitions of node N, summed (empty when
# /metrics does not answer).
nout() { local w d; w=$(ntrans "$1" withdraw) && d=$(ntrans "$1" drain) && echo $(( w + d )); }

# ---------------------------------------------------------------- requests
# Request helpers. Everything a client does goes through an address unless an
# assertion is about one node, in which case it resolves the name to that
# node's unicast address: vget, vh3get, uget, ubody, batch, served, n200,
# ncode, nfail, mix, batch_until, is_page.
# from edge-e6-anycast.sh (E6.9), unchanged
vget()   { local p=$1; shift; ip netns exec cli curl -s -o /dev/null -w "$W_TCP" -m5 --cacert /tmp/pebble-root.crt "$@" "https://$ZONE/$p" 2>/dev/null; }
vh3get() { local p=$1; shift; ip netns exec cli curl -s -o /dev/null -w "$W_H3" -m"$H3TMO" --http3-only --cacert /tmp/pebble-root.crt "$@" "https://$ZONE/$p" 2>/dev/null; }
uget()   { local n=$1; shift; ip netns exec cli curl -s -o /dev/null -w "$W_TCP" -m5 --cacert /tmp/pebble-root.crt --resolve "$ZONE:443:$(ip_of "$n")" "$@" "https://$ZONE/${RANDOM}" 2>/dev/null; }
ubody()  { local n=$1; shift; ip netns exec cli curl -s -m5 --cacert /tmp/pebble-root.crt --resolve "$ZONE:443:$(ip_of "$n")" "$@" "https://$ZONE/${RANDOM}" 2>/dev/null; }
# v2get — vget through the second address.
v2get()  { local p=$1; shift; vget "$p" --resolve "$ZONE:443:$VIP2" "$@"; }
# batch N tcp|h3 FILE [CURL ARGS] — N fresh connections through the address,
# one "code node" line each (h3 lines drop the version column).
batch() {
  local n=$1 mode=$2 out=$3 i; shift 3
  : > "$out"
  for i in $(seq 1 "$n"); do
    if [ "$mode" = h3 ]; then vh3get "b$i-$RANDOM" "$@" | awk '{print $1, $3}' >> "$out"
    else vget "b$i-$RANDOM" "$@" >> "$out"; fi
  done
}
served()  { awk -v n="$1" '$2==n' "$2" 2>/dev/null | wc -l | tr -d ' '; }   # requests attributed to node n
n200()    { awk '$1=="200"' "$1" 2>/dev/null | wc -l | tr -d ' '; }
ncode()   { awk -v c="$1" '$1==c' "$2" 2>/dev/null | wc -l | tr -d ' '; }
nfail()   { awk '$1!="200"' "$1" 2>/dev/null | wc -l | tr -d ' '; }
mix()     { awk '{print $1}' "$1" 2>/dev/null | sort | uniq -c | tr -s ' \n' ' '; }
batch_until() {
  local n=$1 mode=$2 out=$3 tries=$4 want=$5 i
  for i in $(seq 1 "$tries"); do batch "$n" "$mode" "$out"; [ "$(n200 "$out")" = "$want" ] && return 0; sleep 0.2; done
  return 1
}
is_page() { grep -q 'kapkan-puzzle' <<< "$1"; }
# lines FILE — its line count; vmix FILE — "code/node:count" pairs, one token.
lines() { awk 'END {print NR}' "$1" 2>/dev/null; }
vmix() { awk '{k=$1 "/" ($2 == "" ? "-" : $2); c[k]++} END {for (k in c) printf "%s:%d\n", k, c[k]}' "$1" 2>/dev/null | sort | paste -sd, -; }
# "The address serves", three strengths. serves200 FILE N: N lines, every one
# a 200 attributed to a node. answers FILE N: N lines, every one an HTTP answer
# (not 000) attributed to a node — the header rides `always`, so a 403 or a
# 502 counts. tls_done N FILE [CURL ARGS]: N requests through the address whose
# TLS handshake completed, whatever HTTP did after it (a later -m wins).
serves200() { [ "$(lines "$1")" = "$2" ] && [ "$(awk '$1=="200" && ($2=="edge-1" || $2=="edge-2")' "$1" | wc -l | tr -d ' ')" = "$2" ]; }
answers() { [ "$(lines "$1")" = "$2" ] && [ "$(awk '$1!="000" && ($2=="edge-1" || $2=="edge-2")' "$1" | wc -l | tr -d ' ')" = "$2" ]; }
tls_done() {
  local n=$1 out=$2 i; shift 2
  : > "$out"
  for i in $(seq 1 "$n"); do
    ip netns exec cli curl -s -o /dev/null -m3 -w '%{time_appconnect} %{http_code}\n' --cacert /tmp/pebble-root.crt "$@" "https://$ZONE/t$i-$RANDOM" >> "$out" 2>/dev/null
  done
  [ "$(lines "$out")" = "$n" ] && [ "$(awk '$1+0 > 0' "$out" | wc -l | tr -d ' ')" = "$n" ]
}
# h3_batch N FILE PREFIX — N HTTP/3 requests through the address, one "code
# node" line each, under the h3 allowance: nginx 1.26.3 drops an h3 request
# now and then with `failed to send stream cancellation while closing request`
# in its error log, unrelated to steering. A 000 is retried at once, up to
# three times, until it gives a 200 (the retry's line replaces it in FILE).
# The batch passes when no first try was 000, or when every 000 (failed
# retries included) is matched by one more such line in the two error logs
# and every 000 reached a 200 within its three retries; a 000 without its
# line is a finding, never a margin. Prints one PASS/FAIL line, records
# PREFIX_h3_flakes (first-try 000s) and PREFIX_h3_retries.
h3_batch() {
  local n=$1 out=$2 pre=$3 i k r c z=0 zall=0 tries=0 lost=0 f0 f1 f
  local cancel='failed to send stream cancellation while closing request'
  f0=$(cat /tmp/edge1-nginx-error.log /tmp/edge2-nginx-error.log 2>/dev/null | grep -c "$cancel")
  : > "$out"
  for i in $(seq 1 "$n"); do
    r=$(vh3get "h$i-$RANDOM" | awk '{print $1, $3}'); c=${r%% *}
    if [ "$c" = 000 ]; then
      z=$((z + 1)); zall=$((zall + 1)); k=0
      while [ "$c" != 200 ] && [ "$k" -lt 3 ]; do
        k=$((k + 1)); tries=$((tries + 1))
        r=$(vh3get "h$i-r$k-$RANDOM" | awk '{print $1, $3}'); c=${r%% *}
        [ "$c" = 000 ] && zall=$((zall + 1))
      done
      [ "$c" = 200 ] || lost=$((lost + 1))
    fi
    echo "$r" >> "$out"
  done
  sleep 0.5
  f1=$(cat /tmp/edge1-nginx-error.log /tmp/edge2-nginx-error.log 2>/dev/null | grep -c "$cancel")
  f=$((f1 - f0))
  num "$CUR_ARM" "${pre}_h3_flakes" "$z" count REC -
  num "$CUR_ARM" "${pre}_h3_retries" "$tries" count REC -
  if [ "$z" -eq 0 ] || { [ "$zall" -le "$f" ] && [ "$lost" -eq 0 ]; }; then
    ok "h3 batch of $n within the allowance: $z first-try 000(s), $tries retr(ies), $f nginx stream-cancellation line(s) ($(mix "$out"))"
  else
    bad "h3 batch of $n outside the allowance: $z first-try 000(s), $zall in all, $lost never reached a 200 in three retries, against $f nginx stream-cancellation line(s) ($(mix "$out"))"
    return 1
  fi
}

# The lever and the rung: ntls counts answered handshakes; rung_both says
# both nodes answer RUNGSRC's plain request with the rung's page; zcode is the
# zone's status through one node; e2_lever_on REASON puts the zone's rung in
# manual by the lever and waits for both nodes to take it and serve the page;
# e2_lever_off lifts it; e2_vip_200 waits for 10 of 10 200s through the
# address.
# from edge-e6-anycast.sh (E6.9), unchanged
ntls() { awk '$1!="000"' "$1" 2>/dev/null | wc -l | tr -d ' '; }   # answered = the TLS handshake completed
rung_both() { is_page "$(ubody 1 --interface $RUNGSRC)" && is_page "$(ubody 2 --interface $RUNGSRC)"; }
zcode() { local r; r=$(uget "$1" --interface $RUNGSRC); echo "${r%% *}"; }   # the zone's status through node N
e2_lever_on() {
  local et1 et2 i got=""
  et1=$(sfield 1 accepted_etag); et2=$(sfield 2 accepted_etag)
  if [ "$(lever POST $ZONE "{\"mode\":\"manual\",\"ttl_seconds\":300,\"reason\":\"$1\"}")" = "200" ] &&
     wait_ne 15 "$et1" sfield 1 accepted_etag && wait_ne 15 "$et2" sfield 2 accepted_etag; then
    ok "the zone's rung is manual by the lever ($1), taken by both nodes in one poll"
  else
    bad "the lever ($1) did not reach both nodes: accepted_etag edge-1 $(sfield 1 accepted_etag) (was $et1), edge-2 $(sfield 2 accepted_etag) (was $et2)"
  fi
  for i in $(seq 1 25); do if rung_both; then got=yes; break; fi; sleep 0.2; done
  if [ -n "$got" ]; then ok "…and both nodes answer a plain request with the rung's page"; else bad "the rung's page is not served by both nodes under the lever"; fi
}
e2_lever_off() {
  local et1 et2
  et1=$(sfield 1 accepted_etag); et2=$(sfield 2 accepted_etag)
  if [ "$(lever DELETE $ZONE)" = "200" ] && wait_ne 15 "$et1" sfield 1 accepted_etag && wait_ne 15 "$et2" sfield 2 accepted_etag; then
    ok "the lever lifted: both nodes follow the zone's file again (challenge: off)"
  else
    bad "lifting the lever: accepted_etag edge-1 $(sfield 1 accepted_etag) (was $et1), edge-2 $(sfield 2 accepted_etag) (was $et2)"
  fi
}
e2_vip_200() {
  batch_until 10 tcp /tmp/e2-back.txt 50 10
  if [ "$(n200 /tmp/e2-back.txt)" = "10" ]; then ok "the zone serves 200 through the VIP again ($(served edge-1 /tmp/e2-back.txt)/$(served edge-2 /tmp/e2-back.txt))"; else bad "after lifting both causes: $(mix /tmp/e2-back.txt)"; fi
}
# fp ADDR — the SHA-256 fingerprint of the leaf a node serves for the zone.
# from edge-e6-anycast.sh (E6.9), unchanged
fp() { ip netns exec cli sh -c "openssl s_client -connect $1:443 -servername $ZONE -CAfile /tmp/pebble-root.crt </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256" | cut -d= -f2; }

# flood_write — $W/flood.py ZONE SECONDS PATH [COOKIE [BINDIP]]: one source
# flooding at ~50 attempts a second; counts statuses and tells a challenge
# page (403 with the puzzle) from a bare 403.
# from edge-e4.sh (E4), changed: written into $W by a function
flood_write() {
  cat > "$W/flood.py" <<'PY'
import http.client, ssl, sys, time, json
zone, secs, path = sys.argv[1], float(sys.argv[2]), sys.argv[3]
cookie = sys.argv[4] if len(sys.argv) > 4 else ""
bind = sys.argv[5] if len(sys.argv) > 5 else None
ctx = ssl.create_default_context(cafile="/tmp/pebble-root.crt")
end = time.time() + secs; codes = {}; last = None
while time.time() < end:
    try:
        c = http.client.HTTPSConnection(zone, 443, context=ctx, timeout=3, source_address=(bind, 0) if bind else None)
        c.request("GET", path, headers={"Cookie": "kapkan_clr=" + cookie} if cookie else {}); r = c.getresponse(); b = r.read()
        k = "page" if r.status == 403 and b"kapkan-puzzle" in b else str(r.status)
        codes[k] = codes.get(k, 0) + 1; last = k; c.close()
    except Exception:
        codes["err"] = codes.get("err", 0) + 1
    time.sleep(0.02)
print(json.dumps({"codes": codes, "last": last}))
PY
}

# old_rule N — one pass of the v1.8 guide's loop, the predicate E7 retires:
# announce only while /healthz answers 200 AND the zone answers through the
# node's own :443 without an error status (`curl -sf --resolve zone:443:
# 127.0.0.1 https://zone/`), withdraw on anything else. Prints the verdict and
# the HTTP status the zone probe saw. It never runs birdc.
# from edge-e6-anycast.sh (E6.9), unchanged
old_rule() {
  local n=$1 ns st hrc zrc
  ns=$(ns_of "$n")
  ip netns exec "$ns" curl -sf -m1 -o /dev/null "http://127.0.0.1:910$n/healthz"; hrc=$?
  st=$(ip netns exec "$ns" curl -sf -m2 --cacert /tmp/pebble-root.crt --resolve "$ZONE:443:127.0.0.1" -o /dev/null -w '%{http_code}' "https://$ZONE/" 2>/dev/null); zrc=$?
  if [ "$hrc" -eq 0 ] && [ "$zrc" -eq 0 ]; then echo "announce ${st:-000}"; else echo "withdraw ${st:-000}"; fi
}

# ================================================================ the v1.8 watch, the steady state
# Functions only.

# oldrule_start — the v1.8 guide's withdraw rule in watch mode beside the
# product, the negative control: one pass a second on each node, each pass one
# line "EPOCH announce|withdraw CODE healthz=H" in $W/oldrule-N.log. It never
# runs birdc: it only says what the v1.8 loop would have done. Paused (no
# lines) while $W/oldrule.pause exists. oldrule_start [N...] (default both).
# MAIN shell only (OLDRULE_PID).
oldrule_start() {
  local n nodes=("$@")
  [ $# -gt 0 ] || nodes=(1 2)
  for n in "${nodes[@]}"; do
    (
      while :; do
        [ -e "$W/oldrule.pause" ] && { sleep 0.5; continue; }
        t=$EPOCHREALTIME; r=$(old_rule "$n"); h=$(hcode "$n")
        echo "$t $r healthz=$h" >> "$W/oldrule-$n.log"; sleep 1
      done
    ) &
    OLDRULE_PID[$n]=$!
  done
}
# oldrule_lines N T0 T1 — the watch's lines with an epoch in [T0, T1] (T1 may
# be inf).
oldrule_lines() {
  local t1=$3
  [ "$t1" = inf ] && t1=1e18
  awk -v a="$2" -v b="$t1" '$1+0 >= a+0 && $1+0 <= b+0' "$W/oldrule-$1.log" 2>/dev/null
}
# oldrule_all N T0 T1 VERDICT — every line of node N's watch in [T0, T1] says
# VERDICT, and there are at least three (fewer: the watch did not run, which
# proves nothing). Prints what it saw either way, for the caller's PASS or
# FAIL line.
oldrule_all() {
  local all cnt other
  all=$(oldrule_lines "$1" "$2" "$3")
  cnt=$(printf '%s' "$all" | grep -c .)
  if [ "$cnt" -lt 3 ]; then
    echo "the watch did not run: $cnt line(s) from edge-$1 in the window"
    return 1
  fi
  other=$(printf '%s\n' "$all" | awk -v v="$4" '$2 != v')
  if [ -n "$other" ]; then
    echo "edge-$1: $(printf '%s\n' "$other" | grep -c .) of $cnt lines are not $4 (first: $(printf '%s\n' "$other" | head -1))"
    return 1
  fi
  echo "edge-$1: $cnt of $cnt lines say $4"
}
# oldrule_first N VERDICT T0 — the epoch of node N's first watch line at or
# after T0 that says VERDICT (nothing, rc 1, when none has yet).
oldrule_first() {
  local t
  t=$(oldrule_lines "$1" "$3" inf | awk -v v="$2" '$2 == v {print $1; exit}')
  [ -n "$t" ] && echo "$t"
}
# oldrule_mix N T0 T1 — node N's verdicts in [T0, T1] with their counts, as
# one token: "announce:12,withdraw:3" ("none" when the watch wrote nothing).
oldrule_mix() {
  local m
  m=$(oldrule_lines "$1" "$2" "$3" | awk '{c[$2]++} END {for (v in c) printf "%s:%d\n", v, c[v]}' | sort | paste -sd, -)
  echo "${m:-none}"
}
# oldrule_token N T0 T1 — the same for a per-node list: the verdict alone when
# there was one, else the mix with "/" between its parts.
oldrule_token() {
  local m
  m=$(oldrule_mix "$1" "$2" "$3")
  case $m in
    *,*) echo "${m//,//}" ;;
    *:*) echo "${m%%:*}" ;;
    *) echo "$m" ;;
  esac
}

# ---------------------------------------------------------------- S0
# The steady state every arm starts from (setup and B build it). s0_why prints
# the first condition of S0 that does not hold, or nothing when all do.
s0_why() {
  local n name p q a f x
  for name in rtr edge1 edge2; do
    bc "$name" show status >/dev/null 2>&1 || { echo "bird in $name does not answer on /run/bird-$name.ctl"; return; }
    [ "${BIRD_VARIANT[$name]:-}" = normal ] || { echo "bird in $name runs the '${BIRD_VARIANT[$name]:-}' configuration, not the normal one"; return; }
    cmp -s "$W/bird-$name.conf" "$W/bird-$name.conf.s0" || { echo "$W/bird-$name.conf is not the normal configuration"; return; }
  done
  for p in e1 e2; do est "$p" || { echo "rtr's session $p is not Established"; return; }; done
  bfd_up || { echo "rtr does not have both BFD sessions Up"; return; }
  for a in $VIP1 $VIP2; do
    [ "$(fib_nhs "$a")" = "$E1,$E2" ] || { echo "rtr's FIB route to $a has the nexthops '$(fib_nhs "$a")', not $E1,$E2"; return; }
  done
  for n in 1 2; do
    p=$(cat "/tmp/edge$n-nginx.pid" 2>/dev/null)
    if ! alive "$p" || [ "$(cat "/proc/$p/comm" 2>/dev/null)" != nginx ]; then
      echo "edge-$n's nginx master is not running (pid file: '$p')"; return
    fi
    for q in $(nginx_pids "$n"); do stopped "$q" && { echo "edge-$n's nginx process $q is stopped"; return; }; done
    listen443 "$n" || { echo "nothing listens on edge-$n's :443"; return; }
  done
  for n in 1 2; do
    edge_alive "$n" || { echo "kapkan edge on edge-$n is not running"; return; }
    stopped "${EDGE_PID[$n]:-}" && { echo "kapkan edge on edge-$n is stopped"; return; }
    [ "${EDGE_VARIANT[$n]:-}" = s0 ] || { echo "kapkan edge on edge-$n runs the '${EDGE_VARIANT[$n]:-}' edge.yaml, not s0"; return; }
    x=$(hcode "$n"); [ "$x" = 200 ] || { echo "edge-$n's /healthz answers $x, not 200"; return; }
    [ "$(sfield "$n" converged)" = true ] || { echo "edge-$n is not converged"; return; }
  done
  for n in 1 2; do
    alive "${CONS_PID[$n]:-}" || { echo "edge-$n's consumer is not running"; return; }
    [ "${CONS_DRY[$n]:-}" = 0 ] || { echo "edge-$n's consumer runs in watch mode (dry)"; return; }
  done
  for n in 1 2; do
    for a in $VIP1 $VIP2; do
      steer_is "$n" "$a" 200 announce ok ||
        { echo "edge-$n's /steer $a answers $SR_CODE $(jt "d.get('verdict', '') + ' ' + d.get('reason', '')" <<< "$SR_BODY"), not 200 announce ok"; return; }
    done
  done
  for n in 1 2; do
    # Falsifiable: an unanswered /healthz reads false, never "no drain".
    [ "$(hz "$n" "'steering' in d and d['steering'].get('drained') is None")" = true ] ||
      { echo "edge-$n's /healthz shows a node-wide drain: $(hz "$n" "d.get('steering', {}).get('drained')")"; return; }
    f=""
    for x in "/var/lib/kapkan-edge$n/steering"/drain* "/var/lib/kapkan-edge$n/steering/new_node"; do
      [ -e "$x" ] && f="$f ${x##*/}"
    done
    [ -z "$f" ] || { echo "edge-$n has drain files:$f"; return; }
    [ -e "/var/lib/kapkan-edge$n/certs/$ZONE/current" ] || { echo "edge-$n has no $ZONE certificate on disk"; return; }
  done
  [ -e "/var/lib/kapkan-edge2/certs/$ZONEB/current" ] || { echo "edge-2 has no $ZONEB certificate on disk"; return; }
  no_lever || { echo "the brain holds a lever on $ZONE (or does not answer for it)"; return; }
  brain_up || { echo "the brain does not answer"; return; }
  origin_up || { echo "the origin does not answer"; return; }
  for x in edge1 edge2 origin; do
    f=$(ip netns exec "$x" iptables -S 2>/dev/null | grep -v '^-P ' | paste -sd';' -)
    [ -z "$f" ] || { echo "iptables rules left in $x: $f"; return; }
  done
  ip -n rtr rule show | grep -q '^100:' && { echo "rtr has an ip rule at preference 100"; return; }
  alive "$MON_PID" || { echo "the FIB monitor is not running"; return; }
  for n in 1 2; do alive "${OLDRULE_PID[$n]:-}" || { echo "the v1.8 watch on edge-$n is not running"; return; }; done
  [ -e "$W/oldrule.pause" ] && { echo "the v1.8 watch is paused"; return; }
}
# assert_s0 [SECS=0] — S0 holds, waiting up to SECS for it. Counts nothing
# (the caller does); prints the first failing condition, and S0_WHY keeps it.
assert_s0() {
  local end=$(( ${EPOCHREALTIME%.*} + ${1:-0} ))
  while :; do
    S0_WHY=$(s0_why)
    [ -z "$S0_WHY" ] && return 0
    [ "${EPOCHREALTIME%.*}" -ge "$end" ] && break
    sleep 1
  done
  info "the steady state does not hold: $S0_WHY"
  return 1
}

# fresh_holddown N... — every target's hold-down ladder reset on each node, in
# parallel: `-s reset-holddown` returns once the daemon has taken the request,
# and the level reads 0 from the tick that applies it, hence the 2-s wait.
# Silent when it worked; a FAIL line per node when it did not.
fresh_holddown() {
  local n rc a addrs good lv
  local -A pid=()
  for n in "$@"; do kedge "$n" -s reset-holddown > "$W/reset-$n.out" 2>&1 & pid[$n]=$!; done
  for n in "$@"; do
    wait "${pid[$n]}"; rc=$?
    addrs="$VIP1 $VIP2"; [ "${EDGE_VARIANT[$n]:-}" = r ] && addrs=$VIP1
    if [ "$rc" = 0 ] && grep -qx 'kapkan edge: kapkan edge took the hold-down reset for every target' "$W/reset-$n.out"; then
      good=""
      for _ in $(seq 1 20); do
        good=yes
        for a in $addrs; do [ "$(steer_f "$n" "$a" "d['hold_down']['level']")" = 0 ] || { good=""; break; }; done
        [ -n "$good" ] && break
        sleep 0.1
      done
      if [ -z "$good" ]; then
        lv=""; for a in $addrs; do lv="$lv $a=$(steer_f "$n" "$a" "d['hold_down']['level']")"; done
        bad "reset-holddown on edge-$n: the hold-down level did not read 0 within 2 s:$lv"
      fi
    else
      bad "reset-holddown on edge-$n: rc $rc, $(tr '\n' ' ' < "$W/reset-$n.out")"
    fi
  done
}

# restore_s0 ARM — put back everything an arm may have changed, in an order
# that never needs what comes later, then wait up to 60 s for S0. MAIN shell
# only (it may start nginx, kapkan edge and consumers). A failure stops the
# run: the arms after it would start from a state nobody described.
restore_s0() {
  local arm=$1 n p name restarted="" et1 et2 copied="" was
  info "restoring the steady state after arm $arm"
  # What an arm that stopped half-way may have left running or set.
  for p in "$E7MON_PID" "$FLOOD_PID" "$HOLD_PID"; do [ -n "$p" ] && { kill "$p" 2>/dev/null; wait "$p" 2>/dev/null; }; done
  E7MON_PID=""; FLOOD_PID=""; HOLD_PID=""
  # shellcheck disable=SC2086 # one pid per word
  [ -n "$TD_PIDS" ] && kill -INT $TD_PIDS 2>/dev/null
  for p in $TD_PIDS; do wait "$p" 2>/dev/null; done
  TD_PIDS=""; BFB_DRAIN_OK=""; H3TMO=5
  rm -f "$W/oldrule.pause"
  for n in 1 2; do alive "${OLDRULE_PID[$n]:-}" || oldrule_start "$n"; done
  for name in edge1 edge2 origin; do
    ip netns exec "$name" iptables -F INPUT; ip netns exec "$name" iptables -F OUTPUT
  done
  while ip -n rtr rule show | grep -q '^100:'; do ip -n rtr rule del pref 100 || break; done
  vips_restore
  ip -n rtr link set r-e1 up; ip -n rtr link set r-e2 up
  for n in 1 2; do
    ip -n "edge$n" link set "e$n-r" up
    ip -n "edge$n" route replace default via "10.0.$n.1"
  done
  for name in rtr edge1 edge2; do
    if ! bc "$name" show status >/dev/null 2>&1 || [ "${BIRD_VARIANT[$name]:-}" != normal ] ||
       ! cmp -s "$W/bird-$name.conf" "$W/bird-$name.conf.s0"; then
      bird_stop "$name"
      if [ "$name" = rtr ]; then bird_conf_rtr normal; else bird_conf_node "${name#edge}" normal; fi
      bird_start "$name" || bad "restore: bird in $name did not start"
      restarted="$restarted $name"
    fi
  done
  for p in e1 e2; do
    if bc rtr show protocols "$p" 2>/dev/null | grep -q 'Automatic shutdown'; then
      bc rtr enable "$p" >/dev/null
    elif ! est "$p" && [[ " $restarted " != *" rtr "* ]] && [[ " $restarted " != *" edge${p#e} "* ]]; then
      # A session left down by a fault comes back on bird's own retry only
      # after a minute or more: restart it on both ends, as arm L does.
      bc rtr restart "$p" >/dev/null; bc "edge${p#e}" restart rtr >/dev/null
    fi
  done
  for n in 1 2; do
    nginx_thaw "$n"
    [ -e "/tmp/edge$n-nginx.pid.e7" ] && mv -f "/tmp/edge$n-nginx.pid.e7" "/tmp/edge$n-nginx.pid"
    p=$(cat "/tmp/edge$n-nginx.pid" 2>/dev/null)
    if ! alive "$p" || [ "$(cat "/proc/$p/comm" 2>/dev/null)" != nginx ] || ! listen443 "$n"; then
      nginx_kill "$n"; nginx_start "$n"
      wait_nginx "$n" || bad "restore: nginx on edge-$n did not start"
    fi
  done
  if ! brain_up; then
    kill_brain
    p=$(cat /tmp/brain.pid 2>/dev/null)
    [ -n "$p" ] && grep -q /tmp/brain.yaml "/proc/$p/cmdline" 2>/dev/null && kill -9 "$p" 2>/dev/null
    start_brain
    brain_up || bad "restore: the brain did not start"
  fi
  no_lever || e2_lever_off
  was=$(cat /tmp/zones.yaml 2>/dev/null)
  zones_s0; zones_yaml
  [ "$(cat /tmp/zones.yaml)" = "$was" ] || reload_brain
  for n in 1 2; do
    if [ -d "$W/certbak-$n" ]; then
      rm -rf "/var/lib/kapkan-edge$n/certs/$ZONE"
      cp -a "$W/certbak-$n" "/var/lib/kapkan-edge$n/certs/$ZONE"
      rm -rf "$W/certbak-$n"
      copied=yes
    fi
  done
  if [ -n "$copied" ]; then
    # nginx serves what it read at its last reload: force one render so it
    # reads the certificates put back, then the zone's own extra file again.
    et1=$(sfield 1 accepted_etag); et2=$(sfield 2 accepted_etag)
    ZONE_EXTRA=$EXTRA2; zones_yaml; reload_brain
    wait_ne 15 "$et1" sfield 1 accepted_etag; wait_ne 15 "$et2" sfield 2 accepted_etag
    wait_eq 30 true sfield 1 converged; wait_eq 30 true sfield 2 converged
    ZONE_EXTRA=$EXTRA; zones_yaml; reload_brain
  fi
  origin_up || { pkill -f "^python3 $W/origin\.py"; origin_start || bad "restore: the origin did not start"; }
  for n in 1 2; do
    [ -n "${EDGE_PID[$n]:-}" ] && kill -CONT "${EDGE_PID[$n]}" 2>/dev/null
    if ! edge_alive "$n" || [ "${EDGE_VARIANT[$n]:-}" != s0 ]; then
      edge_kill "$n" TERM
      edge_yaml "$n" s0
      edge_check "$n" || bad "restore: edge-$n's s0 edge.yaml fails -check: $(tr '\n' ' ' < "$W/check-$n.out")"
      edge_start "$n"
    fi
  done
  for n in 1 2; do wait_eq 30 200 hcode "$n" || bad "restore: edge-$n's /healthz is not 200 after 30 s"; done
  for n in 1 2; do
    kedge "$n" -s undrain > "$W/restore-undrain-$n.out" 2>&1
    for a in $VIP1 $VIP2; do kedge "$n" -s undrain -vip "$a" >> "$W/restore-undrain-$n.out" 2>&1; done
  done
  for n in 1 2; do
    if ! alive "${CONS_PID[$n]:-}" || [ "${CONS_DRY[$n]:-}" != 0 ]; then
      consumer_stop "$n"   # by CONS_PID, or by its netns when that is empty
      consumer_start "$n" 0 || bad "restore: edge-$n's consumer did not start"
    fi
  done
  fresh_holddown 1 2
  if ! assert_s0 60; then
    bad "could not restore the steady state after arm $arm: $S0_WHY; the arms after it did not run"
    STOPPED=$arm
    return 1
  fi
  info "the steady state is back"
}

# ================================================================ arms C E G I J K L M N R
# The network and the speaker. Each arm starts from the steady state (both
# nodes announce both addresses through bird) and ends with nothing: main
# checks the steady state after it and restores it when needed.

# pre_fresh N — an arm's precondition: every hold-down on edge-N reset
# (fresh_holddown, whose FAIL line fails the arm). On failure the caller
# skips its body.
pre_fresh() {
  local f0=$FAIL
  fresh_holddown "$1"
  [ "$FAIL" -eq "$f0" ] && return 0
  info "precondition: edge-$1's hold-down did not reset (above); the arm's body is skipped"
  return 1
}
# rejoin_ok T_ADD UNTIL T_BACK — a node's rejoin after nginx came back at
# T_BACK, with a hold-down running until UNTIL: no earlier than UNTIL - 0.1 s
# (the hold-down), no earlier than T_BACK + 9 s (ten ok ticks, one tick's
# phase early), and no later than 3 s after the later of UNTIL and T_BACK +
# 10 s.
rejoin_ok() {
  awk -v a="${1:-x}" -v u="${2:-x}" -v b="${3:-x}" 'BEGIN {
    if (a !~ /^[0-9.]+$/ || u !~ /^[0-9.]+$/ || b !~ /^[0-9.]+$/) exit 1
    m = (u > b + 10) ? u : b + 10
    exit !(a >= u - 0.1 && a >= b + 9.0 && a <= m + 3.0)
  }'
}
# hold_binds UNTIL T_BACK — UNTIL - (T_BACK + 10 s), in ms: how much later
# than ten ok ticks the hold-down let the node back (negative: it did not
# bind).
hold_binds() {
  if [ -n "${1:-}" ] && [ -n "${2:-}" ] && [ "$1" != - ]; then
    awk -v u="$1" -v b="$2" 'BEGIN { printf "%.1f", (u - b - 10) * 1000 }'
  else
    echo none
  fi
}
t_later() { [ -n "${1:-}" ] && [ -n "${2:-}" ] && awk -v a="$1" -v b="$2" 'BEGIN { printf "%.6f\n", (a > b ? a : b) }'; }
# kapkan edge's counters on edge-N for one address: soft and refused probes,
# and withdrawals for refusals (labels in name order: reason, to, vip).
probes_soft()    { nmetric "$1" "kapkan_edge_steer_probe_total{result=\"soft\",vip=\"$2\"}"; }
probes_refused() { nmetric "$1" "kapkan_edge_steer_probe_total{result=\"refused\",vip=\"$2\"}"; }
tr_refused()     { nmetric "$1" "kapkan_edge_steer_transitions_total{reason=\"refused\",to=\"withdraw\",vip=\"$2\"}"; }
fib_only() { [ "$(fib_nhs "$VIP1")" = "$1" ] && [ "$(fib_nhs "$VIP2")" = "$1" ]; }   # NHS: both addresses on exactly these nexthops
# bird_says NAME TEXT CMD... — bird's answer to CMD, its runs of spaces
# squeezed (bird pads its columns), contains TEXT.
bird_says() { local n=$1 s=$2 out; shift 2; out=$(bc "$n" "$@" 2>&1 | tr -s ' '); grep -qF -- "$s" <<< "$out"; }
lv() { steer_snap "$1" "$2" | awk '{ print $4 }'; }   # N A: the hold-down level

# ------------------------------------------------------------------ arm C
arm_C() {
  say "ARM C — nginx dies on edge-2: the router drops the node within seconds and takes it back after ten ok ticks; a restart under 1.5 s moves nothing"
  pre_fresh 2 || return 0
  local a k t t_kill t_gone t_back t_add line cause n snap hu hs lvl reason
  local tries=0 quick=0 p0 d t_q tq_gone tq_back outage=none end
  local -A hu_of=()
  # 1-2. Every nginx process of edge-2 killed. kapkan edge withdraws after
  # three refused probes, and the consumer's own safety fires after three
  # refused periods: the two race at about three seconds, and either is right.
  t_kill=$EPOCHREALTIME; C_TKILL=$t_kill
  nginx_kill 2
  t_gone=$(wait_listen 2 0 3)
  if [ -n "$t_gone" ]; then
    ok "nginx killed on edge-2: :443 closed $(ms "$t_kill" "$t_gone") ms after the kill"
  else
    bad "edge-2 still listens on :443 3 s after its nginx was killed"
  fi
  for a in "$VIP1" "$VIP2"; do
    k=${a##*.}
    t=$(fib_wait "$a" "gone:$E2" "$t_kill" 10)
    numchk C "c_kill_to_fib_vip$k" "$(msd "$t_kill" "$t")" ms '<=6000' "nginx dead on edge-2: the router's FIB drops edge-2 for $a"
    line=$(until_ok 5 clog_text 2 "^<5>withdraw $(rx "$a") " "$t_kill")
    case $line in
      "<5>withdraw $a protocol=vip_$k cause=kapkan verdict=withdraw reason=refused bird=disabled") cause=kapkan ;;
      "<5>withdraw $a protocol=vip_$k cause=safety bird=disabled") cause=safety ;;
      *) cause="" ;;
    esac
    if [ -n "$cause" ]; then
      ok "edge-2's consumer disabled vip_$k, $cause first: $line"
    else
      bad "edge-2's consumer logged no withdrawal of $a on kapkan edge's verdict or by its safety: '${line:-nothing within 5 s}'"
    fi
    numrec C "c_cause_vip$k" "${cause:-none}" text
    t=$(until_ok 5 nlog_vc 2 "$a" announce withdraw refused "$t_kill")
    n=$(nlog_count 2 "$t_kill" inf 'steering verdict changed' "target=$a" from=announce to=withdraw reason=refused level=WARN)
    if [ -n "$t" ] && within "$n" '>=1'; then
      ok "edge-2 logged the change at WARN: msg=\"steering verdict changed\" target=$a from=announce to=withdraw reason=refused"
    else
      bad "edge-2's log has no WARN record msg=\"steering verdict changed\" target=$a from=announce to=withdraw reason=refused since the kill (first record: ${t:-none}; at WARN: $n): $(nlog 2 "$t_kill" inf 'steering verdict changed' "target=$a" | cut -f2 | tr '\n' ' ')"
    fi
    snap=$(until_ok 5 snap_is 2 "$a" 503 withdraw)
    read -r _ _ reason lvl hu hs _ <<< "$snap"
    if [ "${reason:-} ${lvl:-}" = "refused 1" ] && [ "${hu:--}" != - ] && [ "${hs:--}" != - ]; then
      ok "edge-2's /steer for $a: 503 withdraw refused, hold-down level 1 for $(sd "$hs" "$hu") s"
      hu_of[$k]=$hu
    else
      bad "edge-2's /steer for $a after the kill: '${snap:-no 503 withdraw within 5 s}' (want 503 withdraw refused, level 1, with since and until)"
    fi
  done
  # 3. edge-1 alone carries the address, over TCP and HTTP/3; the node
  # attribution says who answered.
  batch 40 tcp "$W/c-tcp.txt"
  if serves200 "$W/c-tcp.txt" 40 && [ "$(served edge-1 "$W/c-tcp.txt")" = 40 ]; then
    ok "with edge-2 withdrawn, 40 fresh TCP connections to $ZONE all get 200 from edge-1"
  else
    bad "with edge-2 withdrawn, 40 TCP requests: $(vmix "$W/c-tcp.txt") (want 200 from edge-1 for all 40)"
  fi
  h3_batch 20 "$W/c-h3.txt" c
  if [ "$(served edge-1 "$W/c-h3.txt")" = 20 ]; then
    ok "...and all 20 HTTP/3 answers came from edge-1"
  else
    bad "with edge-2 withdrawn, 20 HTTP/3 requests: $(vmix "$W/c-h3.txt") (want every answer from edge-1)"
  fi
  # 4. nginx back. At level 1 the hold-down does not bind here: nginx comes
  # back only after the batches above, so ten ok ticks end after the
  # hold-down does. That the hold-down itself keeps a node out is arm E's.
  nginx_start 2; wait_nginx 2
  t_back=$(wait_listen 2 1 5); C_TBACK=$t_back
  if [ -n "$t_back" ]; then ok "nginx restarted on edge-2 and listens on :443"; else bad "edge-2's nginx did not listen on :443 within 5 s of its start"; fi
  for a in "$VIP1" "$VIP2"; do
    k=${a##*.}
    hu=${hu_of[$k]:-}
    t_add=$(fib_wait "$a" "has:$E2" "${t_back:-$t_kill}" 40)
    if rejoin_ok "$t_add" "$hu" "$t_back"; then
      ok "edge-2 rejoined $a $(ms "$t_back" "$t_add") ms after nginx returned: not before its hold-down ended, not before ten ok ticks, and within 3 s of the later"
    else
      bad "edge-2's rejoin of $a: FIB at ${t_add:-never}, hold-down until ${hu:-unknown}, nginx back at ${t_back:-never}; want no earlier than until - 0.1 s and back + 9 s, no later than 3 s after the later of until and back + 10 s"
    fi
    numrec C "c_back_to_fib_vip$k" "$(msd "$t_back" "$t_add")" ms
    numrec C "c_hold_binds_vip$k" "$(hold_binds "$hu" "$t_back")" ms
  done
  # 5. A restart quicker than three ticks and three safety periods moves
  # nothing. The restart is the rig's own: when it takes longer than 1.5 s
  # the check means nothing, so it is tried once more and the miss recorded.
  while :; do
    pre_fresh 2 || return 0
    bfb_begin C-quick "$VIP1" "$VIP2"
    p0=$(probes_refused 2 "$VIP1")
    t_q=$EPOCHREALTIME
    nginx_kill 2
    tq_gone=$(wait_listen 2 0 3)
    # Restart as soon as kapkan edge has counted one refused probe: the
    # outage is then real to the product, and as short as the rig can make it.
    end=$(after 2)
    while :; do
      d=$(delta "$p0" "$(probes_refused 2 "$VIP1")")
      [ "$d" != none ] && [ "$d" -gt 0 ] && break
      past "$end" && break
      sleep 0.05
    done
    nginx_start 2
    tq_back=$(wait_listen 2 1 3)
    outage=$(msd "$tq_gone" "$tq_back")
    if within "$outage" '<=1500'; then quick=1; break; fi
    [ "$tries" -ge 1 ] && break
    tries=$((tries + 1))
    info "the rig's own restart of nginx took $outage ms (the check needs <= 1500): once more"
    wait_nginx 2; fib_both_back 60 || true
  done
  if [ "$quick" = 1 ]; then
    numchk C c_quick_outage "$outage" ms '<=1500' "nginx killed and restarted on edge-2, :443 closed meanwhile"
    num C c_quick_retries "$tries" count PASS '<=1'
    numchk C c_quick_refused "$(delta "$p0" "$(probes_refused 2 "$VIP1")")" count '>=1' "kapkan edge saw the outage: refused probes of $VIP1 counted"
    wait_nginx 2
    snooze 12
    bfb_end C-quick
    n=$(clog_count 2 '^<5>safety state=fired ' "$t_q" "$EPOCHREALTIME")
    if [ "$n" = 0 ]; then
      ok "edge-2's consumer's safety did not fire over the quick restart"
    else
      bad "edge-2's consumer's safety fired over the quick restart ($n): $(clog 2 '^<[0-9]>safety ' "$t_q" | cut -f2 | tr '\n' ' ')"
    fi
  else
    bad "the restart took $outage ms; the check needs <= 1500"
    num C c_quick_outage "$outage" ms FAIL '<=1500'
    num C c_quick_retries "$tries" count FAIL '<=1'
    wait_nginx 2; fib_both_back 60 || true
  fi
}

# ------------------------------------------------------------------ arm E
arm_E() {
  say "ARM E — the hold-down doubles with each flap: 10, 20, 40, then 60 s; from the second flap on it, not the ten ok ticks, sets the rejoin"
  pre_fresh 2 || return 0
  local k want t_kill t t_back t_add snap snap8 lvl hu hs lvl8 tr70 tr80 tr7 tr8 b
  tr70=$(tr_refused 2 "$VIP1"); tr80=$(tr_refused 2 "$VIP2")
  for k in 1 2 3 4; do
    case $k in 1) want=10 ;; 2) want=20 ;; 3) want=40 ;; *) want=60 ;; esac
    t_kill=$EPOCHREALTIME
    nginx_kill 2
    t=$(fib_wait "$VIP1" "gone:$E2" "$t_kill" 10)
    numchk E "e_kill_to_fib_l$k" "$(msd "$t_kill" "$t")" ms '<=6000' "flap $k: nginx killed on edge-2, the router's FIB drops edge-2 for $VIP1"
    snap=$(until_ok 5 snap_is 2 "$VIP1" 503 withdraw)
    read -r _ _ _ lvl hu hs _ <<< "$snap"
    if [ "${lvl:-}" = "$k" ]; then
      ok "flap $k: /steer $VIP1 reads hold-down level $k"
    else
      bad "flap $k: /steer $VIP1: '${snap:-no 503 withdraw within 5 s}' (want level $k)"
    fi
    numchk E "e_hold_l$k" "$(sd "$hs" "$hu")" s "[$((want - 1)),$((want + 1))]" "flap $k: the hold-down runs $want s"
    snap8=$(until_ok 5 snap_is 2 "$VIP2" 503 withdraw)
    lvl8=$(awk '{ print $4 }' <<< "$snap8")
    tr7=$(tr_refused 2 "$VIP1"); tr8=$(tr_refused 2 "$VIP2")
    if [ "$lvl8" = "$k" ] && [ "$(delta "$tr70" "$tr7")" = "$k" ] && [ "$(delta "$tr80" "$tr8")" = "$k" ]; then
      ok "flap $k: $VIP2 at level $k too, and each address's withdraw (refused) transitions grew by exactly one per flap ($k)"
    else
      bad "flap $k: $VIP2 '${snap8:-no 503 withdraw}'; withdraw (refused) transitions since the first flap: $VIP1 $(delta "$tr70" "$tr7"), $VIP2 $(delta "$tr80" "$tr8") (want $k each)"
    fi
    # nginx back at once: ten ok ticks would rejoin long before the
    # hold-down ends, from the second flap on.
    nginx_start 2; wait_nginx 2
    t_back=$(wait_listen 2 1 5)
    [ -n "$t_back" ] || bad "flap $k: edge-2's nginx did not listen on :443 within 5 s of its start"
    t_add=$(fib_wait "$VIP1" "has:$E2" "${t_back:-$t_kill}" 80)
    if rejoin_ok "$t_add" "$hu" "$t_back"; then
      ok "flap $k: edge-2 rejoined $VIP1 $(ms "$t_back" "$t_add") ms after nginx returned, as the hold-down and the ten ticks allow"
    else
      bad "flap $k: edge-2's rejoin: FIB at ${t_add:-never}, hold-down until ${hu:-unknown}, nginx back at ${t_back:-never}; want no earlier than until - 0.1 s and back + 9 s, no later than 3 s after the later of until and back + 10 s"
    fi
    numrec E "e_rejoin_minus_until_l$k" "$(msd "$hu" "$t_add")" ms
    b=$(hold_binds "$hu" "$t_back")
    if [ "$k" = 1 ]; then
      numrec E e_binds_l1 "$b" ms
    else
      numchk E "e_binds_l$k" "$b" ms '>=2000' "flap $k: the hold-down, not the ten ok ticks, set the rejoin"
    fi
    # The next flap needs both addresses announced again (the same tick).
    fib_wait "$VIP2" "has:$E2" "${t_back:-$t_kill}" 80 >/dev/null || bad "flap $k: edge-2 did not rejoin $VIP2 within 80 s"
  done
  # Level 4 would otherwise stand for ten minutes.
  fresh_holddown 2
}

# ------------------------------------------------------------------ arm G
# g_safety LABEL PFX T_KILL T_GONE — edge-2's consumer's safety fired on the
# third refused probe after nginx's death: its fired line, both statics
# disabled with cause=safety, and the router's FIB within a second of the
# first disable. The safety probes are the curl shim's https://127.0.0.1/
# calls, each with its start and exit code (7: refused). Sets G_TFIRE, the
# start of the first birdc disable.
g_safety() {
  local lab=$1 p=$2 t_kill=$3 t_gone=${4:-$3} a k t run n first before
  G_TFIRE=""
  if until_ok 20 clog_first 2 '^<5>safety state=fired probe=refused listener=none periods=3$' "$t_kill" >/dev/null; then
    ok "$lab: edge-2's consumer: safety state=fired probe=refused listener=none periods=3"
  else
    bad "$lab: edge-2's consumer's safety did not fire within 20 s of nginx's death: $(clog 2 '^<[0-9]>safety ' "$t_kill" | cut -f2 | tr '\n' ' ')"
    return 1
  fi
  for a in "$VIP1" "$VIP2"; do
    k=${a##*.}
    if until_ok 3 clog_first 2 "^<5>withdraw $(rx "$a") protocol=vip_$k cause=safety bird=disabled\$" "$t_kill" >/dev/null; then
      ok "$lab: ...and disabled vip_$k: withdraw $a protocol=vip_$k cause=safety bird=disabled"
    else
      bad "$lab: no 'withdraw $a protocol=vip_$k cause=safety bird=disabled' line: $(clog 2 "^<[0-9]>[a-z_]+ $(rx "$a") " "$t_kill" | cut -f2 | tr '\n' ' ')"
    fi
  done
  G_TFIRE=$(shim_times 2 birdc 'disable vip_' "$t_kill" inf | awk 'NR == 1')
  if [ -z "$G_TFIRE" ]; then bad "$lab: no birdc disable by edge-2's consumer since nginx's death"; return 1; fi
  # Over the probes started up to the disable: the last three refused, the
  # one before them not, and the first of the three after the kill.
  run=$(shim_lines 2 curl 'https://127\.0\.0\.1/$' 0 "$G_TFIRE" | awk -F'\t' '
    { split($2, f, " "); sub(/^rc=/, "", f[1]); t[NR] = $1; r[NR] = f[1] }
    END {
      n = 0; for (i = NR; i >= 1 && r[i] == "7"; i--) n++
      printf "%d %s %s\n", n, (n > 0 ? t[NR - n + 1] : "-"), (NR - n >= 1 ? r[NR - n] : "none")
    }')
  read -r n first before <<< "$run"
  numchk G "${p}_probes_to_fire" "$n" count '=3' "$lab: refused safety probes in a row up to the fire"
  if [ "$n" = 3 ] && [ "$before" != 7 ] && [ "$before" != none ] && awk -v f="$first" -v k="$t_kill" 'BEGIN { exit !(f > k) }'; then
    ok "$lab: the safety fired on the third refusal: the probe before them exited $before, and the first refusal started after nginx was killed"
  else
    bad "$lab: the safety's probes up to the fire: $n refused in a row, the one before them exited '$before', the first refusal started at $first (nginx killed at $t_kill)"
  fi
  numchk G "${p}_gone_to_fire" "$(msd "$t_gone" "$G_TFIRE")" ms '<=15000' "$lab: nginx gone to the safety's first disable"
  for a in "$VIP1" "$VIP2"; do
    k=${a##*.}
    t=$(fib_wait "$a" "gone:$E2" "$t_gone" 20)
    numchk G "${p}_fire_to_fib_vip$k" "$(msd "$G_TFIRE" "$t")" ms '<=1000' "$lab: the router's FIB follows the safety's disable for $a"
  done
}
# g_back LABEL T0 — kapkan edge answers on edge-2 again: its consumer enables
# both statics (bird=enabled) and the router's FIB has edge-2 back.
g_back() {
  local lab=$1 t0=$2 a k tan t
  for a in "$VIP1" "$VIP2"; do
    k=${a##*.}
    tan=$(until_ok 30 clog_first 2 "^<5>announce $(rx "$a") protocol=vip_$k reason=ok bird=enabled\$" "$t0")
    t=$(fib_wait "$a" "has:$E2" "$t0" 40)
    if [ -n "$tan" ] && [ -n "$t" ]; then
      ok "$lab: edge-2's consumer enabled vip_$k again (announce $a reason=ok bird=enabled) and the router's FIB has edge-2 back for $a"
    else
      bad "$lab: edge-2 back for $a: the consumer's announce at ${tan:-never}, the FIB at ${t:-never}"
    fi
  done
}
arm_G() {
  say "ARM G — the consumer's own safety: with kapkan edge dead or stopped, three refused probes in a row withdraw the node"
  pre_fresh 2 || return 0
  local a k t_e t_kill t_gone t_s t_stop t425 tan n pmax
  # G1: kapkan edge dead, then nginx dies. Nobody owns the read address, so
  # the consumer holds; only its safety can act.
  t_e=$EPOCHREALTIME
  edge_kill 2 KILL
  if until_ok 3 clog_first 2 '^<4>hold status_listen=127\.0\.0\.1:9102 owner=none$' "$t_e" >/dev/null; then
    ok "G1: kapkan edge killed on edge-2; its consumer holds: nobody owns 127.0.0.1:9102"
    t_kill=$EPOCHREALTIME
    nginx_kill 2
    t_gone=$(wait_listen 2 0 3)
    [ -n "$t_gone" ] || bad "G1: edge-2 still listens on :443 3 s after its nginx was killed"
    g_safety G1 g1 "$t_kill" "${t_gone:-$t_kill}"
  else
    # nginx still runs: the steady state's restore brings kapkan edge back.
    bad "precondition: G1: edge-2's consumer logged no 'hold status_listen=127.0.0.1:9102 owner=none' within 3 s of kapkan edge's death; the arm's body is skipped"
    return 0
  fi
  # Restore G1: nginx back; the safety clears, but with kapkan edge still
  # dead the consumer holds (no announce). Then kapkan edge back: 425 while
  # it starts, then 200, and the consumer enables both statics.
  t_s=$EPOCHREALTIME
  nginx_start 2; wait_nginx 2
  wait_listen 2 1 5 >/dev/null || bad "G1 restore: edge-2's nginx does not listen on :443"
  if until_ok 10 clog_first 2 '^<6>safety state=clear$' "$t_s" >/dev/null; then
    ok "G1 restore: nginx back on edge-2; the consumer's safety clears"
  else
    bad "G1 restore: no 'safety state=clear' within 10 s of nginx's return: $(clog 2 '^<[0-9]>safety ' "$t_s" | cut -f2 | tr '\n' ' ')"
  fi
  sleep 5
  n=$(clog_count 2 '^<5>announce ' "$t_s" "$EPOCHREALTIME")
  if [ "$n" = 0 ] && consumer_alive 2; then
    ok "G1 restore: with kapkan edge still dead, the consumer announces nothing for 5 s (it holds on owner=none)"
  else
    bad "G1 restore: with kapkan edge dead the consumer logged $n announce line(s) (alive: $(consumer_alive 2 && echo yes || echo no))"
  fi
  t_s=$EPOCHREALTIME
  edge_start 2
  t425=$(until_ok 20 clog_first 2 "^<6>hold $(rx "$VIP1") protocol=vip_7 http=425 verdict=unknown reason=starting\$" "$t_s")
  tan=$(until_ok 30 clog_first 2 "^<5>announce $(rx "$VIP1") protocol=vip_7 reason=ok bird=enabled\$" "$t_s")
  if [ -n "$t425" ] && [ -n "$tan" ] && awk -v a="$t425" -v b="$tan" 'BEGIN { exit !(a < b) }'; then
    ok "G1 restore: kapkan edge restarted; the consumer held on 425 (unknown, starting), then announced on 200"
  else
    bad "G1 restore: after kapkan edge's restart: the 425 hold at ${t425:-never}, the announce at ${tan:-never} (want the hold first)"
  fi
  g_back "G1 restore" "$t_s"
  # G2: kapkan edge SIGSTOPped, then nginx dies. The look still finds root's
  # listener on 127.0.0.1:9102, so there is no owner=none: each period's
  # first read times out, the other pair holds with it, and the safety fires.
  pre_fresh 2 || return 0
  t_stop=$EPOCHREALTIME
  edge_stop 2
  t_kill=$EPOCHREALTIME
  nginx_kill 2
  t_gone=$(wait_listen 2 0 3)
  [ -n "$t_gone" ] || bad "G2: edge-2 still listens on :443 3 s after its nginx was killed"
  g_safety G2 g2 "$t_kill" "${t_gone:-$t_kill}"
  for a in "$VIP1" "$VIP2"; do
    k=${a##*.}
    if until_ok 2 clog_first 2 "^<4>hold $(rx "$a") protocol=vip_$k no_answer curl=28\$" "$t_stop" >/dev/null; then
      ok "G2: with kapkan edge stopped, the consumer holds $a: hold $a protocol=vip_$k no_answer curl=28"
    else
      bad "G2: no 'hold $a protocol=vip_$k no_answer curl=28' line since kapkan edge was stopped: $(clog 2 '^<[0-9]>hold ' "$t_stop" | cut -f2 | tr '\n' ' ')"
    fi
  done
  n=$(clog_count 2 '^<4>hold status_listen=.* owner=none$' "$t_stop" "${G_TFIRE:-$EPOCHREALTIME}")
  if [ "$n" = 0 ]; then ok "G2: the read address kept its owner: no owner=none hold"; else bad "G2: the consumer logged owner=none $n time(s) with kapkan edge only stopped"; fi
  pmax=$(shim_times 2 curl 'https://127\.0\.0\.1/$' "${t_gone:-$t_kill}" "${G_TFIRE:-0}" |
    awk 'NR > 1 { d = ($1 - p) * 1000; if (d > m) m = d } { p = $1 } END { if (NR < 2) print "none"; else printf "%.1f", m }')
  numchk G g2_period_max "$pmax" ms '<=5000' "G2: with kapkan edge stopped, the longest period between the safety's probes (one 2-s read timeout each)"
  # Restore G2: nginx first, and kapkan edge thawed only once the safety has
  # cleared: thawed earlier, it would withdraw on refusals and start a
  # hold-down.
  t_s=$EPOCHREALTIME
  nginx_start 2; wait_nginx 2
  if wait_listen 2 1 5 >/dev/null && until_ok 10 clog_first 2 '^<6>safety state=clear$' "$t_s" >/dev/null; then
    ok "G2 restore: nginx back on edge-2; the consumer's safety clears"
  else
    bad "G2 restore: nginx listening: $(listen443 2 && echo yes || echo no); the safety's lines since: $(clog 2 '^<[0-9]>safety ' "$t_s" | cut -f2 | tr '\n' ' ')"
  fi
  edge_cont 2
  if until_ok 10 snap_is 2 "$VIP1" 200 announce >/dev/null; then
    ok "G2 restore: kapkan edge thawed; /steer $VIP1 answers 200 announce"
  else
    bad "G2 restore: /steer $VIP1 10 s after the thaw: $(steer_snap 2 "$VIP1")"
  fi
  g_back "G2 restore" "$t_s"
}

# ------------------------------------------------------------------ arm I
# i_watch LABEL SECS FROZEN T0 — /steer for both addresses on edge-2 once a
# second for SECS seconds from T0: every answer 200 announce, and from the
# third second on the report's probe_error set (and frozen, when FROZEN is 1).
i_watch() {
  local lab=$1 secs=$2 fz=$3 t0=$4 i a snap code verdict probe frozen perr reads=0 first_bad=""
  for i in $(seq 1 "$secs"); do
    sleep_until "$(tadd "$t0" "$i")"
    for a in "$VIP1" "$VIP2"; do
      snap=$(steer_snap 2 "$a"); reads=$((reads + 1))
      read -r code verdict _ _ _ _ _ probe frozen perr _ <<< "$snap"
      if [ "$code $verdict" != "200 announce" ]; then
        [ -n "$first_bad" ] || first_bad="$a at +${i} s: $snap"
      elif [ "$i" -ge 3 ] && { [ "$perr" != set ] || { [ "$fz" = 1 ] && [ "$frozen" != true ]; }; }; then
        [ -n "$first_bad" ] || first_bad="$a at +${i} s (probe $probe): $snap"
      fi
    done
  done
  if [ -z "$first_bad" ]; then
    ok "$lab: $reads reads of /steer over $secs s: always 200 announce, and from the third second the report says why ($([ "$fz" = 1 ] && echo 'frozen, ')probe_error set)"
  else
    bad "$lab: /steer during the soft failure: $first_bad"
  fi
}
i_probe_ok() { local a; for a in "$VIP1" "$VIP2"; do [ "$(steer_snap 2 "$a" | awk '{ print $8 }')" = ok ] || return 1; done; }
# i_alerts N — edge-N's nginx error log lines saying it ran out of
# connections (not the `..., reusing connections` warning, which means it
# made room).
i_alerts() { local c; c=$(grep -cE '\[alert\] [0-9]+#[0-9]+: [0-9]+ worker_connections are not enough$' "/tmp/edge$1-nginx-error.log" 2>/dev/null); echo "${c:-0}"; }
# i_fresh_connect ADDR — a fresh connection from the client to ADDR:443 that
# sends nothing: eof (a full nginx accepts and closes at once), silent (an
# nginx with room waits for the handshake), reset, or connect_failed.
i_fresh_connect() {
  ip netns exec cli python3 -c '
import socket, sys
try:
    s = socket.create_connection((sys.argv[1], 443), timeout=1)
except OSError:
    print("connect_failed")
    raise SystemExit(0)
try:
    print("eof" if s.recv(1) == b"" else "byte")
except socket.timeout:
    print("silent")
except OSError:
    print("reset")
' "$1" 2>/dev/null
}
arm_I() {
  say "ARM I — soft probes: a frozen nginx and exhausted workers on edge-2 withdraw nothing (by design), and the report says why"
  pre_fresh 2 || return 0
  local t_f t_h t_pc s7 s8 bpid n0 n1 full live fresh done_l r end i
  # I1: every nginx process of edge-2 SIGSTOPped for 12 s. Requests hashed
  # there hang: steering does not withdraw a frozen terminator.
  bfb_begin I-stop "$VIP1" "$VIP2"
  s7=$(probes_soft 2 "$VIP1"); s8=$(probes_soft 2 "$VIP2")
  nginx_freeze 2
  t_f=$EPOCHREALTIME
  batch 10 tcp "$W/i-stop.txt" -m 1 & bpid=$!
  i_watch I1 12 1 "$t_f"
  wait "$bpid"
  numrec I i_stop_vip_mix "$(vmix "$W/i-stop.txt")" text
  numrec I i_stop_oldrule_e2 "$(oldrule_mix 2 "$t_f" "$(tadd "$t_f" 12)")" text
  numchk I i_stop_soft_vip7 "$(delta "$s7" "$(probes_soft 2 "$VIP1")")" count '>=3' "I1: soft probes of $VIP1 counted while nginx was frozen"
  numchk I i_stop_soft_vip8 "$(delta "$s8" "$(probes_soft 2 "$VIP2")")" count '>=3' "I1: soft probes of $VIP2 counted while nginx was frozen"
  nginx_thaw 2
  if until_ok 5 i_probe_ok; then
    ok "I1: nginx thawed; the probe reads ok again on both addresses"
  else
    bad "I1: 5 s after the thaw the probe reads $(steer_snap 2 "$VIP1" | awk '{ print $8 }')/$(steer_snap 2 "$VIP2" | awk '{ print $8 }')"
  fi
  bfb_end I-stop
  # I2: edge-2's worker_connections exhausted by half-open TLS handshakes.
  # The control comes first: nginx full (the holder's count, nginx's own
  # alert, a fresh connection closed at once); a soft count over a pool that
  # is not full would prove nothing.
  bfb_begin I-exh "$VIP1" "$VIP2"
  s7=$(probes_soft 2 "$VIP1"); s8=$(probes_soft 2 "$VIP2")
  n0=$(i_alerts 2)
  t_h=$EPOCHREALTIME
  ip netns exec cli python3 -u "$W/holder.py" "$E2" 443 600 15 "$HOLDSRC" > "$W/holder.out" 2>&1 & HOLD_PID=$!
  full=$(until_ok 5 grep -m1 '^full live=' "$W/holder.out")
  end=$(tadd "$t_h" 5); n1=$n0
  while :; do n1=$(i_alerts 2); [ "$n1" -gt "$n0" ] && break; past "$end" && break; sleep 0.2; done
  fresh=$(i_fresh_connect "$E2")
  live=$(sed -n 's/^full live=\([0-9]*\) .*/\1/p' <<< "$full")
  if [ "$fresh" = eof ]; then num I i_exh_fresh eof text PASS =eof; else num I i_exh_fresh "${fresh:-none}" text FAIL =eof; fi
  if [ -n "$full" ] && [ "$n1" -gt "$n0" ] && [ "$fresh" = eof ]; then
    ok "I2: edge-2's nginx is full: the holder reports '$full'; its error log gained $((n1 - n0)) 'worker_connections are not enough' alert(s); a fresh connection reads EOF"
  else
    bad "i_exh_control: edge-2's nginx is not shown full: the holder '${full:-no full line within 5 s}', alerts $n0 -> $n1, a fresh connection: ${fresh:-nothing}; the rest of I2 is skipped"
    kill "$HOLD_PID" 2>/dev/null; wait "$HOLD_PID" 2>/dev/null; HOLD_PID=""
    return 0
  fi
  numrec I i_exh_live "${live:-none}" count
  t_pc=$EPOCHREALTIME
  batch 10 tcp "$W/i-exh.txt" -m 1 & bpid=$!
  i_watch I2 10 0 "$t_pc"
  numchk I i_exh_soft_vip7 "$(delta "$s7" "$(probes_soft 2 "$VIP1")")" count '>=3' "I2: soft probes of $VIP1 counted while nginx was full"
  numchk I i_exh_soft_vip8 "$(delta "$s8" "$(probes_soft 2 "$VIP2")")" count '>=3' "I2: soft probes of $VIP2 counted while nginx was full"
  wait "$bpid"
  numrec I i_exh_vip_mix "$(vmix "$W/i-exh.txt")" text
  # The holder lets go by itself 15 s after nginx was full.
  done_l=$(until_ok 12 grep -m1 '^done live=' "$W/holder.out")
  r=$(sed -n 's/.* reopened=\([0-9]*\)$/\1/p' <<< "$done_l")
  if [ -n "$done_l" ]; then ok "I2: the holder let go: $done_l"; else bad "I2: the holder never reported its end: $(tail -2 "$W/holder.out" | tr '\n' ' ')"; fi
  numrec I i_exh_reopened "${r:-none}" count
  for i in $(seq 1 30); do alive "$HOLD_PID" || break; sleep 0.1; done
  if alive "$HOLD_PID"; then kill "$HOLD_PID" 2>/dev/null; fi
  wait "$HOLD_PID" 2>/dev/null; HOLD_PID=""
  if until_ok 10 i_probe_ok; then
    ok "I2: released, the probe reads ok again on both addresses"
  else
    bad "I2: 10 s after the release the probe reads $(steer_snap 2 "$VIP1" | awk '{ print $8 }')/$(steer_snap 2 "$VIP2" | awk '{ print $8 }')"
  fi
  bfb_end I-exh
}

# ------------------------------------------------------------------ arm J
arm_J() {
  say "ARM J — drain and undrain $VIP1 on edge-2: out in the period that reads it, kept across a restart, back after ten ok ticks, the ladder untouched"
  pre_fresh 2 || return 0
  local t t7 t8 t_s level0 lvl lvl8 out rc t_d t_wret t_since t_dis t_read t_fib t_r t_u t_add end n w7 w8
  local code verdict reason at first_at="" viol="" n425=0 nat=0
  # The seed: one flap, so the level reads 1 and can be seen to stay put
  # both ways (a drain counted as a flap would read 2; a drain or a restart
  # that dropped the ladder, 0). The flap the ladder counts is kapkan edge's
  # own withdraw: the consumer's safety (three refused periods) races it
  # (three refused ticks) and may take the node out of the FIB first, and
  # nginx back before kapkan edge withdrew would leave the level at 0. So
  # nginx returns only once both addresses answer 503 withdraw.
  t_s=$EPOCHREALTIME
  nginx_kill 2
  t=$(fib_wait "$VIP1" "gone:$E2" "$t_s" 10)
  w7=$(until_ok 10 snap_is 2 "$VIP1" 503 withdraw); w8=$(until_ok 10 snap_is 2 "$VIP2" 503 withdraw)
  nginx_start 2; wait_nginx 2
  t7=$(fib_wait "$VIP1" "has:$E2" "$t_s" 40); t8=$(fib_wait "$VIP2" "has:$E2" "$t_s" 40)
  if [ -z "$t" ] || [ -z "$w7" ] || [ -z "$w8" ] || [ -z "$t7" ] || [ -z "$t8" ] || ! until_ok 15 hold_over 2 "$VIP1" || ! until_ok 15 hold_over 2 "$VIP2"; then
    bad "precondition: the seed flap: out of the FIB at ${t:-never}, kapkan edge's 503 withdraw $([ -n "$w7" ] && echo seen || echo 'not seen')/$([ -n "$w8" ] && echo seen || echo 'not seen'), back at ${t7:-never}/${t8:-never}, hold-downs until '$(steer_snap 2 "$VIP1" | awk '{ print $5 }')'/'$(steer_snap 2 "$VIP2" | awk '{ print $5 }')'; J's body is skipped"
    return 0
  fi
  level0=$(lv 2 "$VIP1"); lvl8=$(lv 2 "$VIP2")
  numchk J j_seed_level "$level0" count '=1' "the seed: one flap of edge-2's nginx left $VIP1's ladder at"
  if [ "$lvl8" = 1 ]; then ok "the seed left $VIP2 at level 1 too"; else bad "the seed left $VIP2 at level '$lvl8', not 1"; fi
  # 1. The drain, and -wait until the speaker read it.
  bfb_begin J-other "$VIP2"
  t_d=$EPOCHREALTIME
  out=$(kedge 2 -s drain -vip "$VIP1" -reason e7-J -wait 2>&1); rc=$?
  t_wret=$EPOCHREALTIME
  if [ "$rc" = 0 ] && grep -qxF "kapkan edge: drained $VIP1 (reason \"e7-J\")" <<< "$out" &&
     grep -qE "^kapkan edge: $(rx "$VIP1"): drain read by kapkan-steer-bird at [^[:space:]]+\$" <<< "$out"; then
    ok "kapkan edge -s drain -vip $VIP1 -wait: exit 0 once kapkan-steer-bird read the drain ($(sd "$t_d" "$t_wret") s)"
  else
    bad "kapkan edge -s drain -vip $VIP1 -reason e7-J -wait: exit $rc: $(tr '\n' ' ' <<< "$out")"
  fi
  lvl=$(lv 2 "$VIP1")
  if [ "$lvl" = "$level0" ]; then ok "the drain left the ladder at level $level0"; else bad "after the drain $VIP1 reads level '$lvl', not $level0"; fi
  # 2. Its timing, from the FIB back to the read that saw it.
  t_fib=$(fib_wait "$VIP1" "gone:$E2" "$t_d" 10)
  t_since=$(until_ok 5 nlog_vc 2 "$VIP1" announce drain drained "$t_d")
  t_dis=$(shim_times 2 birdc 'disable vip_7$' "$t_d" inf | awk 'NR == 1')
  t_read=""
  [ -z "$t_dis" ] || t_read=$(shim_times 2 curl "/steer\\?vip=$(rx "$VIP1")&" "$t_d" "$t_dis" | awk 'END { print }')
  numchk J j_read_to_disable "$(msd "$t_read" "$t_dis")" ms '<=500' "the consumer disabled vip_7 in the period whose read saw the drain"
  numchk J j_since_to_fib "$(msd "$t_since" "$t_fib")" ms '<=3000' "kapkan edge's change to drain, to the router's FIB without edge-2"
  numchk J j_drain_to_fib "$(msd "$t_d" "$t_fib")" ms '<=4000' "kapkan edge -s drain, to the router's FIB without edge-2"
  numchk J j_wait_return_to_fib "$(msd "$t_wret" "$t_fib")" ms '<=500' "-wait's return, to the router's FIB without edge-2"
  if clog_first 2 "^<5>withdraw $(rx "$VIP1") protocol=vip_7 cause=kapkan verdict=drain reason=drained bird=disabled\$" "$t_d" >/dev/null; then
    ok "edge-2's consumer: withdraw $VIP1 protocol=vip_7 cause=kapkan verdict=drain reason=drained bird=disabled"
  else
    bad "edge-2's consumer logged no drain withdrawal of $VIP1: $(clog 2 "^<[0-9]>[a-z_]+ $(rx "$VIP1") " "$t_d" | cut -f2 | tr '\n' ' ')"
  fi
  # 3. The drain survives a restart: before its first tick kapkan edge says
  # 425 (unknown, starting) and nothing else; the first answer it evaluated
  # (it carries `at`) is the drain, and so is every later one.
  t_r=$EPOCHREALTIME
  edge_kill 2 TERM; edge_start 2
  end=$(tadd "$t_r" 20)
  while ! past "$end"; do
    read -r code verdict reason _ _ _ at _ <<< "$(steer_snap 2 "$VIP1")"
    if [ "${at:--}" = - ]; then
      case "$code $verdict $reason" in
        "000 "*) ;;
        "425 unknown starting") n425=$((n425 + 1)) ;;
        *) [ -n "$viol" ] || viol="an answer without at: $code $verdict $reason" ;;
      esac
    else
      [ -n "$first_at" ] || first_at=$at
      nat=$((nat + 1))
      [ "$code $verdict $reason" = "503 drain drained" ] || [ -n "$viol" ] || viol="an answer at $at: $code $verdict $reason"
    fi
    sleep 0.25
  done
  if [ -n "$first_at" ] && [ -z "$viol" ]; then
    ok "across edge-2's restart: 425 starting until the first evaluated answer, and 503 drain drained from it on ($n425 before, $nat with at)"
  else
    bad "across edge-2's restart: ${viol:-no answer carried at within 20 s} ($n425 answers 425 starting, $nat with at)"
  fi
  numrec J j_restart_first_at_ms "$(msd "$t_r" "$first_at")" ms
  t=$(fib_first "$VIP1" "has:$E2" "$t_r")
  n=$(clog_count 2 "^<5>announce $(rx "$VIP1") " "$t_r" "$end")
  if [ -z "$t" ] && [ "$n" = 0 ]; then
    ok "the drained address stayed out of the router's FIB, and the consumer announced nothing, across the restart"
  else
    bad "across the restart: the router's FIB had edge-2 for $VIP1 at ${t:-never}; the consumer logged $n announce line(s)"
  fi
  lvl=$(lv 2 "$VIP1")
  if [ "$lvl" = "$level0" ]; then ok "after the restart the ladder still reads level $level0 (saved and loaded)"; else bad "after the restart $VIP1 reads level '$lvl', not $level0"; fi
  # 4. The undrain: back after ten ok ticks from a cleared window (the seed's
  # hold-down is long over), and the ladder carries on through it.
  t_u=$EPOCHREALTIME
  out=$(kedge 2 -s undrain -vip "$VIP1" -wait 2>&1); rc=$?
  if [ "$rc" = 0 ] && grep -qxF "kapkan edge: undrained $VIP1" <<< "$out" &&
     grep -qxF 'kapkan edge: waiting up to 43s (recover_after 10 × 1s)' <<< "$out" &&
     grep -qE "^kapkan edge: $(rx "$VIP1"): announce read by kapkan-steer-bird at [^[:space:]]+\$" <<< "$out"; then
    ok "kapkan edge -s undrain -vip $VIP1 -wait: exit 0 once kapkan-steer-bird read the announce ($(sd "$t_u" "$EPOCHREALTIME") s)"
  else
    bad "kapkan edge -s undrain -vip $VIP1 -wait: exit $rc: $(tr '\n' ' ' <<< "$out")"
  fi
  t_add=$(fib_wait "$VIP1" "has:$E2" "$t_u" 20)
  numchk J j_undrain_to_fib "$(msd "$t_u" "$t_add")" ms '[9000,13000]' "kapkan edge -s undrain, to the router's FIB with edge-2 again"
  numchk J j_level_after "$(lv 2 "$VIP1")" count '=1' "a drain is no flap: after drain, restart and undrain the ladder reads"
  # 5. The other address never moved.
  bfb_end J-other
}

# ------------------------------------------------------------------ arm K
arm_K() {
  say "ARM K — $VIP2 leaves edge-2's kernel: withdrawn as unbound, a flap like any other, back ten ok ticks after it returns"
  pre_fresh 2 || return 0
  local t t_del t_add i snap reason lvl hu hs probe unbound
  bfb_begin K-other "$VIP1"
  # 1. $VIP2 deleted from edge-2's loopback: out of the router's FIB, 503
  # withdraw unbound, a flap at level 1.
  t_del=$EPOCHREALTIME
  ip -n edge2 addr del "$VIP2/32" dev lo
  t=$(fib_wait "$VIP2" "gone:$E2" "$t_del" 10)
  numchk K k_del_to_fib "$(msd "$t_del" "$t")" ms '<=6000' "$VIP2 deleted from edge-2's loopback: the router's FIB drops edge-2 for it"
  snap=$(until_ok 5 snap_is 2 "$VIP2" 503 withdraw)
  read -r _ _ reason lvl hu hs _ probe _ _ unbound _ <<< "$snap"
  if [ "${reason:-} ${unbound:-} ${probe:-} ${lvl:-}" = "unbound true none 1" ]; then
    ok "edge-2's /steer for $VIP2: 503 withdraw unbound, triggers.unbound, no probe on an address the kernel does not hold, hold-down level 1"
  else
    bad "edge-2's /steer for $VIP2 after the delete: '${snap:-no 503 withdraw within 5 s}' (want 503 withdraw unbound, unbound true, probe none, level 1)"
  fi
  numchk K k_hold_l1 "$(sd "$hs" "$hu")" s '[9,11]' "the address's loss counts as a flap: the hold-down runs 10 s"
  if until_ok 3 nlog_vc 2 "$VIP2" announce withdraw unbound "$t_del" >/dev/null; then
    ok "edge-2 logged msg=\"steering verdict changed\" target=$VIP2 from=announce to=withdraw reason=unbound"
  else
    bad "edge-2's log has no record of $VIP2 going from announce to withdraw (unbound)"
  fi
  # 2. edge-1 alone carries $VIP2.
  if [ "$(fib_nhs "$VIP2")" = "$E1" ]; then ok "the router carries $VIP2 to edge-1 alone"; else bad "the router's nexthops for $VIP2: '$(fib_nhs "$VIP2")', not $E1"; fi
  : > "$W/k-v2.txt"
  for i in $(seq 1 10); do v2get "k$i-$RANDOM" >> "$W/k-v2.txt"; done
  if serves200 "$W/k-v2.txt" 10 && [ "$(served edge-1 "$W/k-v2.txt")" = 10 ]; then
    ok "10 requests to $ZONE through $VIP2 all get 200 from edge-1"
  else
    bad "10 requests through $VIP2: $(vmix "$W/k-v2.txt") (want 200 from edge-1 for all)"
  fi
  # 3. The address returns once its hold-down is over: only the ten ok
  # ticks are left to wait.
  if [ -n "${hu:-}" ] && [ "$hu" != - ]; then sleep_until "$(tadd "$hu" 0.5)"; fi
  t_add=$EPOCHREALTIME
  ip -n edge2 addr add "$VIP2/32" dev lo
  t=$(fib_wait "$VIP2" "has:$E2" "$t_add" 20)
  numchk K k_readd_to_fib "$(msd "$t_add" "$t")" ms '[9000,13000]' "$VIP2 back on edge-2's loopback: the router's FIB has edge-2 again after ten ok ticks"
  # 4. The other address never moved.
  bfb_end K-other
}

# ------------------------------------------------------------------ arm L
# l_restore LABEL T_FAULT OUTAGE [EST] — after a fault on edge-2's leg:
# `birdc restart` on both ends (bird's own retry after a fault takes
# minutes), the session Established, edge-2 back in the router's FIB for
# both addresses. Records OUTAGE (the fault to edge-2's return, the rig's
# own doing) and, when named, EST (the restart to Established).
l_restore() {
  local lab=$1 t_f=$2 nm=$3 en=${4:-} t_r t_est t7 t8
  t_r=$EPOCHREALTIME
  bc rtr restart e2 >/dev/null; bc edge2 restart rtr >/dev/null
  t_est=$(wait_est_at e2 15)
  t7=$(fib_wait "$VIP1" "has:$E2" "$t_r" 20); t8=$(fib_wait "$VIP2" "has:$E2" "$t_r" 20)
  if [ -n "$t_est" ] && [ -n "$t7" ] && [ -n "$t8" ]; then
    ok "$lab restore: birdc restart on both ends; the session Established after $(ms "$t_r" "$t_est") ms and edge-2 back in the router's FIB"
  else
    bad "$lab restore: Established at ${t_est:-never}, edge-2 back in the FIB at ${t7:-never}/${t8:-never}"
  fi
  [ -z "$en" ] || numrec L "$en" "$(msd "$t_r" "$t_est")" ms
  numrec L "$nm" "$(msd "$t_f" "$(t_later "$t7" "$t8")")" ms
}
arm_L() {
  say "ARM L — failure detection below steering: BFD, a link down on either side, and the hold timer without BFD"
  local t t_g name
  # L1: edge-2's leg black-holed. BFD (100 ms x 3) notices; the link stays up.
  t=$EPOCHREALTIME
  blackhole_on edge2 e2-r
  t_g=$(fib_wait "$VIP1" "gone:$E2" "$t" 5)
  numchk L l_bfd "$(msd "$t" "$t_g")" ms '<=1000' "L1: edge-2's leg black-holed: BFD takes edge-2 out of the router's FIB"
  batch 40 tcp "$W/l-bfd.txt"
  if serves200 "$W/l-bfd.txt" 40 && [ "$(served edge-1 "$W/l-bfd.txt")" = 40 ]; then
    ok "L1: 40 fresh TCP connections to $ZONE all get 200 from edge-1"
  else
    bad "L1: 40 TCP requests with edge-2's leg black-holed: $(vmix "$W/l-bfd.txt") (want 200 from edge-1 for all)"
  fi
  blackhole_off edge2 e2-r || bad "L1: the black hole's two rules could not be deleted"
  l_restore L1 "$t" l_bfd_outage_ms l_restart_to_est
  # L2: the router's end of the leg down.
  t=$EPOCHREALTIME
  ip -n rtr link set r-e2 down
  t_g=$(fib_wait "$VIP1" "gone:$E2" "$t" 5)
  numchk L l_link_rtr "$(msd "$t" "$t_g")" ms '<=1000' "L2: the router's end of edge-2's leg down: edge-2 leaves the router's FIB"
  ip -n rtr link set r-e2 up
  l_restore L2 "$t" l_link_rtr_outage_ms
  # L3: the node's end down; it takes the node's default route with it.
  t=$EPOCHREALTIME
  ip -n edge2 link set e2-r down
  t_g=$(fib_wait "$VIP1" "gone:$E2" "$t" 5)
  numchk L l_link_node "$(msd "$t" "$t_g")" ms '<=1000' "L3: edge-2's end of its leg down: edge-2 leaves the router's FIB"
  ip -n edge2 link set e2-r up
  ip -n edge2 route replace default via "$R2"
  l_restore L3 "$t" l_link_node_outage_ms
  # L4: no BFD anywhere: the BGP hold timer (9 s) alone notices the black
  # hole. The consumers re-enable their statics within a period of each
  # bird's start.
  for name in rtr edge1 edge2; do bird_stop "$name"; done
  bird_conf_rtr nobfd; bird_conf_node 1 nobfd; bird_conf_node 2 nobfd
  for name in rtr edge1 edge2; do bird_start "$name" || bad "L4: bird did not start in $name without BFD"; done
  if wait_est e1 30 && wait_est e2 30 && fib_both_back 30; then
    ok "L4: all three birds without BFD: both sessions Established, both nodes back in the router's FIB"
  else
    bad "L4: without BFD: e1 $(est e1 && echo up || echo down), e2 $(est e2 && echo up || echo down), nexthops $(fib_nhs "$VIP1")/$(fib_nhs "$VIP2")"
  fi
  t=$EPOCHREALTIME
  blackhole_on edge2 e2-r
  t_g=$(fib_wait "$VIP1" "gone:$E2" "$t" 15)
  numchk L l_hold "$(msd "$t" "$t_g")" ms '<=12000' "L4: without BFD, the hold timer takes the black-holed edge-2 out of the router's FIB"
  blackhole_off edge2 e2-r || bad "L4: the black hole's two rules could not be deleted"
  for name in rtr edge1 edge2; do bird_stop "$name"; done
  bird_conf_rtr normal; bird_conf_node 1 normal; bird_conf_node 2 normal
  for name in rtr edge1 edge2; do bird_start "$name" || bad "L4 restore: bird did not start in $name"; done
  if wait_est e1 30 && wait_est e2 30 && wait_bfd 10 && fib_both_back 30; then
    ok "L4 restore: all three birds back on their normal configurations: both sessions Established, BFD up, both nodes in the router's FIB"
  else
    bad "L4 restore: e1 $(est e1 && echo up || echo down), e2 $(est e2 && echo up || echo down), BFD $(bc rtr show bfd sessions 2>&1 | grep -c ' Up ') of 2 up, nexthops $(fib_nhs "$VIP1")/$(fib_nhs "$VIP2")"
  fi
  numrec L l_hold_outage_ms "$(msd "$t" "$(fib_first "$VIP1" "has:$E2" "$t")")" ms
}

# ------------------------------------------------------------------ arm M
arm_M() {
  say "ARM M — the router's guard: a node gone wrong has its bogus routes filtered, then its session disabled by the receive limit, back only on birdc enable"
  local a k t t_bs t_sock t_en t_down t_est t_add out i held
  # 1. edge-1 gone wrong: it exports everything, a covering /24 and a
  # default among it. The consumer enables the two statics as soon as bird
  # answers, seconds before the session is up.
  bird_stop edge1
  bird_conf_node 1 wrong
  t_bs=$EPOCHREALTIME
  bird_start edge1 || bad "M1: bird did not start in edge1 on the gone-wrong configuration"
  t_sock=$(bird_ok_at edge1 5)
  for a in "$VIP1" "$VIP2"; do
    k=${a##*.}
    t_en=$(until_ok 5 clog_first 1 "^<5>announce $(rx "$a") protocol=vip_$k reason=ok bird=enabled\$" "$t_bs")
    numchk M "m_sock_to_enable_vip$k" "$(msd "$t_sock" "$t_en")" ms '<=2000' "M1: edge-1's bird answers again; its consumer enables vip_$k within a period and a second"
  done
  if wait_est e1 15; then ok "M1: the router's session with the gone-wrong edge-1 is Established"; else bad "M1: the router's session with edge-1 did not come up within 15 s"; fi
  if until_ok 5 bird_says rtr 'Routes: 2 imported, 2 filtered,' show protocols all e1; then
    ok "M1: the router imports edge-1's two /32s and filters the rest: Routes: 2 imported, 2 filtered"
  else
    bad "M1: the router's routes from edge-1: $(bc rtr show protocols all e1 2>&1 | tr -s ' ' | grep -F 'Routes:')"
  fi
  out=$(bc rtr show route filtered protocol e1 2>&1)
  if grep -qF 198.51.100.0/24 <<< "$out" && grep -qF 0.0.0.0/0 <<< "$out"; then
    ok "M1: the filtered routes are kept and listed: 198.51.100.0/24 and 0.0.0.0/0"
  else
    bad "M1: bird's filtered routes from edge-1: $(tr -s ' \n' ' ' <<< "$out")"
  fi
  out=$(ip -n rtr route show 198.51.100.0/24 proto bird; ip -n rtr route show 0.0.0.0/0 proto bird)
  if [ -z "$out" ]; then ok "M1: neither the /24 nor the default reached the router's FIB"; else bad "M1: the router's FIB took a bogus route: $(tr -s ' \n' ' ' <<< "$out")"; fi
  if fib_both_back 15; then ok "M1: both addresses still on both nodes"; else bad "M1: nexthops $(fib_nhs "$VIP1")/$(fib_nhs "$VIP2"), not both nodes"; fi
  # 2. Eight more routes (12 > 8): the receive limit disables the session.
  t=$EPOCHREALTIME
  bc edge1 enable spam >/dev/null
  t_down=""
  for i in $(seq 1 250); do est e1 || { t_down=$EPOCHREALTIME; break; }; sleep 0.02; done
  numchk M m_limit_to_down "$(msd "$t" "$t_down")" ms '<=1000' "M2: edge-1 floods the router with 12 routes: the receive limit disables its session"
  if bird_says rtr 'Automatic shutdown: Route limit exceeded' show protocols e1; then
    ok "M2: the router says: Automatic shutdown: Route limit exceeded"
  else
    bad "M2: the router's e1: $(bc rtr show protocols e1 2>&1 | tr -s ' ' | tail -1)"
  fi
  if bird_says rtr 'Receive limit: 8 [HIT]' show protocols all e1; then ok "M2: ...Receive limit: 8 [HIT]"; else bad "M2: no 'Receive limit: 8 [HIT]' in the router's view of e1"; fi
  if until_ok 2 grep -qF 'Protocol e1 hits route receive limit (8), action: disable' /tmp/bird-rtr.log; then
    ok "M2: the router's log: Protocol e1 hits route receive limit (8), action: disable"
  else
    bad "M2: the router's log has no 'Protocol e1 hits route receive limit (8), action: disable'"
  fi
  if until_ok 3 fib_only "$E2"; then ok "M2: both addresses on edge-2 alone"; else bad "M2: nexthops $(fib_nhs "$VIP1")/$(fib_nhs "$VIP2"), not edge-2 alone"; fi
  batch 40 tcp "$W/m-limit.txt"
  if serves200 "$W/m-limit.txt" 40 && [ "$(served edge-2 "$W/m-limit.txt")" = 40 ]; then
    ok "M2: 40 fresh TCP connections to $ZONE all get 200 from edge-2"
  else
    bad "M2: 40 TCP requests with edge-1's session disabled: $(vmix "$W/m-limit.txt") (want 200 from edge-2 for all)"
  fi
  # 3. The node fixed does not bring its session back by itself.
  bird_stop edge1
  bird_conf_node 1 normal
  t=$EPOCHREALTIME
  bird_start edge1 || bad "M3: bird did not start in edge1 on its normal configuration"
  for a in "$VIP1" "$VIP2"; do
    k=${a##*.}
    if until_ok 3 clog_first 1 "^<5>announce $(rx "$a") protocol=vip_$k reason=ok bird=enabled\$" "$t" >/dev/null; then
      ok "M3: edge-1's consumer enabled vip_$k again (it came up disabled, as declared)"
    else
      bad "M3: edge-1's consumer did not enable vip_$k within 3 s of bird's start"
    fi
  done
  held=1
  for i in $(seq 1 6); do
    { bird_says rtr 'Automatic shutdown: Route limit exceeded' show protocols e1 && fib_only "$E2"; } || held=0
    sleep 0.5
  done
  if [ "$held" = 1 ]; then
    ok "M3: edge-1 fixed and restarted: for 3 s the router still says Automatic shutdown and both addresses stay on edge-2 alone"
  else
    bad "M3: the disabled session or the FIB moved without birdc enable: e1 '$(bc rtr show protocols e1 2>&1 | tr -s ' ' | tail -1)', nexthops $(fib_nhs "$VIP1")/$(fib_nhs "$VIP2")"
  fi
  # 4. The recovery: `birdc enable` on the router.
  t=$EPOCHREALTIME
  bc rtr enable e1 >/dev/null
  t_est=$(wait_est_at e1 10)
  numchk M m_enable_to_est "$(msd "$t" "$t_est")" ms '<=10000' "M4: birdc enable e1 on the router brings the session back"
  for a in "$VIP1" "$VIP2"; do
    k=${a##*.}
    t_add=$(fib_wait "$a" "has:$E1" "$t" 12)
    numchk M "m_est_to_fib_vip$k" "$(msd "$t_est" "$t_add")" ms '<=2000' "M4: the statics already enabled, edge-1 is back in the router's FIB for $a"
  done
  if until_ok 3 bird_says rtr 'Routes: 2 imported, 0 filtered,' show protocols all e1; then
    ok "M4: the router imports edge-1's two /32s and filters nothing: Routes: 2 imported, 0 filtered"
  else
    bad "M4: the router's routes from edge-1: $(bc rtr show protocols all e1 2>&1 | tr -s ' ' | grep -F 'Routes:')"
  fi
}

# ------------------------------------------------------------------ arm N
arm_N() {
  say "ARM N — bird on edge-2 killed, restarted and reloaded: the consumer re-enables its statics at once, and holds while kapkan edge is down"
  local t t_g t_bs t_sock t_est t_en t_add t_del t_c t_s t_ann sp n up out
  # 1. bird killed: the router drops edge-2 when the session dies with it.
  # The consumer's birdc fails meanwhile (logged, never fatal).
  t=$EPOCHREALTIME
  bird_kill edge2
  t_g=$(fib_wait "$VIP1" "gone:$E2" "$t" 10)
  numchk N n_kill_to_fib "$(msd "$t" "$t_g")" ms '<=1000' "N1: bird killed on edge-2: the router's FIB drops edge-2"
  if until_ok 5 clog_first 2 "^<3>error $(rx "$VIP1") protocol=vip_7 birdc=enable exit=" "$t" >/dev/null && consumer_alive 2; then
    ok "N1: edge-2's consumer logs its failed birdc (error $VIP1 protocol=vip_7 birdc=enable exit=...) and keeps running"
  else
    bad "N1: with bird dead, edge-2's consumer: '$(clog 2 '^<3>error ' "$t" | cut -f2 | awk 'NR == 1')', alive: $(consumer_alive 2 && echo yes || echo no)"
  fi
  t_bs=$EPOCHREALTIME
  bird_start edge2 || bad "N1: bird did not start again in edge2"
  t_sock=$(bird_ok_at edge2 5)
  t_est=$(wait_est_at e2 15)
  numrec N n_start_to_est "$(msd "$t_bs" "$t_est")" ms
  t_en=$(until_ok 5 clog_first 2 "^<5>announce $(rx "$VIP1") protocol=vip_7 reason=ok bird=enabled\$" "$t_bs")
  numchk N n_sock_to_enable "$(msd "$t_sock" "$t_en")" ms '<=2000' "N1: bird answers on its socket again; the consumer enables vip_7 within a period and a second"
  t_add=$(fib_wait "$VIP1" "has:$E2" "$t_bs" 20)
  numrec N n_est_to_fib "$(msd "$t_est" "$t_add")" ms
  fib_both_back 20 || bad "N1: edge-2 is not back in the router's FIB for both addresses"
  # 2. `birdc configure`, the file unchanged, with kapkan edge answering:
  # the statics declared disabled go down until the consumer's next period;
  # the session stays up. The session is sampled through the reload and for
  # a second after the statics return, two seconds at the least: the gap is
  # wherever the configure falls in the consumer's period, from a few ms to
  # a period, so a window that ends with it may hold too few samples to show
  # the sampler was live.
  t=$EPOCHREALTIME
  ( while :; do if est e2; then echo up; else echo down; fi; sleep 0.1; done ) > "$W/n-est.txt" 2>/dev/null & sp=$!
  bc edge2 configure >/dev/null
  t_del=$(fib_wait "$VIP1" "gone:$E2" "$t" 10)
  t_add=$(fib_wait "$VIP1" "has:$E2" "${t_del:-$t}" 10)
  sleep_until "$(f_max "$(tadd "${t_add:-$t}" 1)" "$(tadd "$t" 2)")"
  kill "$sp" 2>/dev/null; wait "$sp" 2>/dev/null
  numchk N n_configure_gap "$(msd "$t_del" "$t_add")" ms '<=2500' "N2: birdc configure on edge-2 takes its statics down until the consumer's next period"
  n=$(grep -c down "$W/n-est.txt"); up=$(grep -c up "$W/n-est.txt")
  if [ "$n" = 0 ] && [ "$up" -ge 5 ]; then ok "N2: the session stayed Established throughout ($up samples)"; else bad "N2: the session during the reload: $up samples up, $n down"; fi
  fib_both_back 10 || bad "N2: edge-2 is not back in the router's FIB for both addresses"
  # 3. The same with kapkan edge stopped: the reload takes the static down
  # and nobody brings it back until kapkan edge answers again.
  t=$EPOCHREALTIME
  edge_kill 2 TERM
  if until_ok 5 clog_first 2 '^<4>hold status_listen=127\.0\.0\.1:9102 owner=none$' "$t" >/dev/null; then
    ok "N3: kapkan edge stopped on edge-2; its consumer holds: nobody owns 127.0.0.1:9102"
  else
    bad "N3: edge-2's consumer logged no 'hold status_listen=127.0.0.1:9102 owner=none' within 5 s"
  fi
  t_c=$EPOCHREALTIME
  bc edge2 configure >/dev/null
  t_g=$(fib_wait "$VIP1" "gone:$E2" "$t_c" 3)
  numchk N n_stopped_configure_to_gone "$(msd "$t_c" "$t_g")" ms '<=3000' "N3: with kapkan edge stopped, birdc configure takes vip_7 down"
  out=$(bc edge2 show protocols vip_7 2>&1 | awk '$1 == "vip_7" { print $4 }')
  if [ "$out" = down ]; then ok "N3: bird shows vip_7 down"; else bad "N3: bird shows vip_7 '$out', not down"; fi
  snooze 10
  t=$(fib_first "$VIP1" "has:$E2" "$t_c")
  n=$(clog_count 2 "^<5>announce $(rx "$VIP1") " "$t_c" "$EPOCHREALTIME")
  if [ -z "$t" ] && [ "$n" = 0 ]; then
    ok "N3: for 10 s nobody brings it back: no FIB return, no consumer announce (it holds while nobody answers)"
  else
    bad "N3: with kapkan edge stopped: the router's FIB had edge-2 back at ${t:-never}; the consumer logged $n announce line(s)"
  fi
  t_s=$EPOCHREALTIME
  edge_start 2
  t_ann=$(until_ok 30 nlog_vc 2 "$VIP1" '*' announce ok "$t_s")
  t_add=$(fib_wait "$VIP1" "has:$E2" "$t_s" 30)
  if awk -v a="${t_ann:-x}" -v b="${t_add:-x}" 'BEGIN { exit !(a ~ /^[0-9.]+$/ && b ~ /^[0-9.]+$/ && b > a && b - a <= 3) }'; then
    ok "N3: kapkan edge back: it announces, and the router's FIB has edge-2 $(ms "$t_ann" "$t_add") ms later"
  else
    bad "N3: kapkan edge back: its announce at ${t_ann:-never}, the FIB at ${t_add:-never} (want the FIB after the announce, within 3 s)"
  fi
  numrec N n_stopped_held "$(sd "$t_c" "$t_add")" s
  fib_both_back 30 || bad "N3: edge-2 is not back in the router's FIB for both addresses"
}

# ------------------------------------------------------------------ arm R
# r_files — the ExaBGP side: the wrapper (an ExaBGP API process around
# `kapkan edge -steer`), the one-word check it runs, and ExaBGP's
# configuration for edge-2.
r_files() {
  cat > "$W/steer-exabgp.sh" <<'EOF'
#!/bin/bash
# steer-exabgp — an ExaBGP API process that announces or withdraws one
# address from kapkan edge's verdict, through `kapkan edge -steer`: exit 0
# announce, 100 withdraw, 101 drain (withdraw); every other code holds and
# sends nothing. ExaBGP starts with nothing announced, so a box that boots,
# or an ExaBGP that restarts, stays out until the first 0. The process
# assumes nothing at its own start, so the first 0 or 100/101 it sees is
# always sent: ExaBGP respawns an API process alone and keeps what the old
# one announced, and a process that assumed "withdrawn" would never send the
# withdraw that follows. ExaBGP acks a withdraw of a route it does not have
# with done.
#
#   STEER_VIP     the address (default 203.0.113.10)
#   STEER_CMD     the check (default: kapkan edge -steer -vip $STEER_VIP
#                 -consumer exabgp-steer); set on ExaBGP's run line it must
#                 be one word, a script's path: ExaBGP splits that line on
#                 blanks
#   STEER_PERIOD  seconds between checks (default 1)
#   STEER_LOG     one line per command sent (default: stderr, which ExaBGP logs)
VIP=${STEER_VIP:-203.0.113.10}
CMD=${STEER_CMD:-kapkan edge -steer -vip $VIP -consumer exabgp-steer}
PERIOD=${STEER_PERIOD:-1}
LOG=${STEER_LOG:-/dev/stderr}
state=unknown
while :; do
  # shellcheck disable=SC2086 # a command and its arguments
  $CMD >/dev/null 2>&1
  rc=$?
  case $rc in
  0) want=announced ;;
  100 | 101) want=withdrawn ;;
  *) want=$state ;;
  esac
  if [ "$want" != "$state" ]; then
    t=$EPOCHREALTIME
    if [ "$want" = announced ]; then
      echo "announce route $VIP/32 next-hop self"
    else
      echo "withdraw route $VIP/32 next-hop self"
    fi
    # ExaBGP answers every command (exabgp.api.ack, on by default): done or
    # error. Anything but done is tried again next period; EOF means ExaBGP
    # is gone.
    ack=''
    read -r -t 5 ack; r=$?
    [ "$r" -eq 1 ] && exit 0
    echo "$t sent=$want rc=$rc ack=${ack:-none} acked=$EPOCHREALTIME" >> "$LOG"
    [ "$ack" = done ] && state=$want
  fi
  sleep "$PERIOD"
done
EOF
  chmod 0755 "$W/steer-exabgp.sh"
  install -o exabgp -m 0644 /dev/null "$W/exabgp-steer.log"
  printf '#!/bin/sh\nexec %s edge -config /tmp/edge2.yaml -steer -vip %s -consumer exabgp-steer\n' "$(readlink -f "$KAPKAN")" "$VIP1" > "$W/steer-cmd.sh"
  chmod 0755 "$W/steer-cmd.sh"
  cat > "$W/exabgp-e2.conf" <<EOF
process steer {
    run /usr/bin/env STEER_VIP=$VIP1 STEER_CMD=$W/steer-cmd.sh STEER_PERIOD=1 STEER_LOG=$W/exabgp-steer.log $W/steer-exabgp.sh;
    encoder text;
}

neighbor $R2 {
    router-id $E2;
    local-address $E2;
    local-as 65002;
    peer-as 65000;
    hold-time 9;
    group-updates false;
    family {
        ipv4 unicast;
    }
    api {
        processes [ steer ];
    }
}
EOF
}
# r_steer OUT ERR — the rig's own `kapkan edge -steer` on edge-2, as the user
# ExaBGP runs its check as, reading as e7rig (no speaker); returns its exit
# code.
r_steer() { ip netns exec edge2 runuser -u exabgp -- "$KAPKAN" edge -config /tmp/edge2.yaml -steer -vip "$VIP1" -consumer e7rig > "$1" 2> "$2"; }
r_wrapper_pids() {
  local p c
  for p in $(ip netns pids edge2 2>/dev/null); do
    c=$(tr '\0' ' ' 2>/dev/null < "/proc/$p/cmdline") || continue
    case $c in "/bin/bash $W/steer-exabgp.sh"*) echo "$p" ;; esac
  done
}
# exa_stop — ExaBGP and its wrapper, by pid.
exa_stop() {
  local i p
  EXA_WRAP_PID=$(r_wrapper_pids | tr '\n' ' ')
  if [ -n "$EXA_PID" ]; then
    kill "$EXA_PID" 2>/dev/null
    for i in $(seq 1 50); do alive "$EXA_PID" || break; sleep 0.1; done
    if alive "$EXA_PID"; then kill -9 "$EXA_PID" 2>/dev/null; fi
    wait "$EXA_PID" 2>/dev/null
  fi
  for p in $EXA_WRAP_PID $(r_wrapper_pids); do kill "$p" 2>/dev/null; done
  EXA_PID=""; EXA_WRAP_PID=""
}
r_hcode_is() { [ "$(hcode "$1")" = "$2" ]; }                                                    # N CODE
r_term_is() { [ "$(steer_snap "$1" "$VIP1" | awk '{ print $12 }')" = "$2" ]; }                   # N STATE
r_converged() { [ "$(sfield 1 converged)" = true ] && [ "$(sfield 2 converged)" = true ]; }
r_nodes_alive() { [ "$(node_f edge-1 "n['alive']")" = true ] && [ "$(node_f edge-2 "n['alive']")" = true ]; }
# r_refused G1 G2 — both nodes refused the document: converged false, the
# generation still G1/G2, test_ok false.
r_refused() {
  [ "$(sfield 1 converged)" = false ] && [ "$(sfield 2 converged)" = false ] &&
    [ "$(sfield 1 generation)" = "$1" ] && [ "$(sfield 2 generation)" = "$2" ] &&
    [ "$(sfield 1 test_ok)" = false ] && [ "$(sfield 2 test_ok)" = false ]
}
# r_h_case CASE — one of arm H's causes, with edge-2 speaking through
# ExaBGP, in h_case's order: the window opens before the cause and closes
# 5 s after the restore's own control; nothing may move, and edge-2's
# withdraw and drain transitions stay where they were.
r_h_case() {
  local c=$1 tr0 tr1 t_pc t_o t_end f0 g1 g2 rc o1 o2 r1 r2 v1 v2 v=0 rs=0
  tr0=$(nout 2)
  bfb_begin "R-H-$c" "$VIP1"
  f0=$FAIL
  # The cause, and its positive control (the lever and the origin's stop
  # check their own).
  case $c in
    lever) e2_lever_on e7-H ;;
    origin_stop) e2_origin_off ;;
    brain_kill)
      kill_brain
      ip netns exec cli curl -s -m1 -o /dev/null "http://$BRAIN:8080/healthz"; rc=$?
      if [ "$rc" = 7 ]; then ok "R.H $c: the brain is down: $BRAIN:8080 refuses"; else bad "R.H $c: the brain's :8080 after the kill: curl exit $rc, not 7 (refused)"; fi
      ;;
    doc_refused)
      g1=$(sfield 1 generation); g2=$(sfield 2 generation)
      ZONE_EXTRA=$EXTRA_BROKEN; zones_yaml; reload_brain
      if until_ok 15 r_refused "$g1" "$g2"; then
        ok "R.H $c: both nodes refused the document: converged false, generation unchanged ($g1, $g2), test_ok false"
      else
        bad "R.H $c: converged $(sfield 1 converged)/$(sfield 2 converged), generation $(sfield 1 generation)/$(sfield 2 generation) (was $g1/$g2), test_ok $(sfield 1 test_ok)/$(sfield 2 test_ok)"
      fi
      ;;
    pidfile)
      mv /tmp/edge2-nginx.pid /tmp/edge2-nginx.pid.e7
      if until_ok 1.5 r_hcode_is 2 503 && until_ok 3 r_term_is 2 unknown; then
        ok "R.H $c: edge-2's pid file renamed: /healthz 503 within 1.5 s, /steer's terminator unknown"
      else
        bad "R.H $c: after the rename: /healthz $(hcode 2), terminator $(steer_snap 2 "$VIP1" | awk '{ print $12 }')"
      fi
      ;;
  esac
  t_pc=$EPOCHREALTIME
  [ "$FAIL" -eq "$f0" ] || info "R.H $c: the positive control failed: the window below cannot show that this cause moves nothing"
  t_o=$(tadd "$t_pc" 3); t_end=$(tadd "$t_pc" 15)
  # The window: the address still answers, and the speaker's own check
  # still says announce.
  batch 40 tcp "$W/rh-$c.txt"
  case $c in
    lever | origin_stop) answers "$W/rh-$c.txt" 40 && v=1 ;;
    *) serves200 "$W/rh-$c.txt" 40 && v=1 ;;
  esac
  if [ "$v" = 1 ]; then ok "R.H $c: 40 requests to $ZONE all answered: $(vmix "$W/rh-$c.txt")"; else bad "R.H $c: 40 requests to $ZONE: $(vmix "$W/rh-$c.txt")"; fi
  sleep_until "$(tadd "$t_pc" 7)"
  r_steer "$W/rh-$c.out" "$W/rh-$c.err"; rc=$?
  if [ "$rc" = 0 ]; then
    ok "R.H $c: kapkan edge -steer as exabgp mid-window: exit 0 ($(awk 'NR == 1' "$W/rh-$c.out"))"
  else
    bad "R.H $c: kapkan edge -steer as exabgp mid-window: exit $rc ($(cat "$W/rh-$c.out" "$W/rh-$c.err" | tr '\n' ' '))"
  fi
  sleep_until "$t_end"
  # The v1.8 rule, asserted where its predicate implies a verdict.
  case $c in
    lever | origin_stop) v1=withdraw; v2=withdraw ;;
    pidfile) v1=announce; v2=withdraw ;;
    *) v1=announce; v2=announce ;;
  esac
  o1=$(oldrule_all 1 "$t_o" "$t_end" "$v1"); r1=$?
  o2=$(oldrule_all 2 "$t_o" "$t_end" "$v2"); r2=$?
  if [ "$r1" = 0 ] && [ "$r2" = 0 ]; then
    ok "R.H $c: the v1.8 rule said $v1 on edge-1 and $v2 on edge-2, as its predicate implies ($o1; $o2)"
  else
    bad "R.H $c: the v1.8 rule, want $v1 on edge-1 and $v2 on edge-2: $o1; $o2"
  fi
  # The restore, its own control, then 5 s more: a withdrawal the restore
  # set off has shown by then.
  case $c in
    lever) e2_lever_off ;;
    origin_stop) e2_origin_on ;;
    brain_kill) start_brain; until_ok 35 r_nodes_alive && rs=1 ;;
    doc_refused) ZONE_EXTRA=$EXTRA; zones_yaml; reload_brain; until_ok 30 r_converged && rs=1 ;;
    pidfile) mv /tmp/edge2-nginx.pid.e7 /tmp/edge2-nginx.pid; until_ok 5 r_hcode_is 2 200 && rs=1 ;;
  esac
  case $c in
    lever | origin_stop) ;;   # each prints its own check
    *) if [ "$rs" = 1 ]; then ok "R.H $c: restored, and its control passed"; else bad "R.H $c: the restore's control failed"; fi ;;
  esac
  sleep 5
  if bfb_end "R-H-$c"; then num R "r_h_${c}_bfb" PASS text PASS -; else num R "r_h_${c}_bfb" FAIL text FAIL -; fi
  tr1=$(nout 2)
  numchk R "r_h_${c}_transitions" "$(delta "$tr0" "$tr1")" count '=0' "R.H $c: edge-2's withdraw and drain transitions over the case, restore included"
  fresh_holddown 2
}
arm_R() {
  say "ARM R — ExaBGP through kapkan edge -steer on edge-2 (stretch): the same verdict, another speaker"
  local t t7 t8 t_x t_k t_back t_add rc line snap hu c
  # 1. edge-2 leaves bird for ExaBGP: its consumer and its bird stop, the
  # router's session with it drops BFD (ExaBGP has none), and kapkan edge on
  # edge-2 steers the first address alone, read by the speaker exabgp-steer.
  consumer_stop 2 || bad "R: edge-2's consumer did not stop"
  bird_stop edge2
  until_ok 5 fib_only "$E1" >/dev/null || bad "R: the router still has edge-2 for an address 5 s after its bird stopped"
  t=$EPOCHREALTIME
  bird_stop rtr
  bird_conf_rtr r
  bird_start rtr || bad "R: the router's bird did not start on its ExaBGP variant"
  wait_est e1 15 || bad "R: the router's session with edge-1 is not back within 15 s"
  t7=$(fib_wait "$VIP1" "has:$E1" "$t" 20); t8=$(fib_wait "$VIP2" "has:$E1" "$t" 20)
  numrec R r_rtr_restart_outage_ms "$(msd "$t" "$(t_later "$t7" "$t8")")" ms
  edge_yaml 2 r
  if edge_check 2; then
    ok "R: edge-2's configuration for ExaBGP (consumer exabgp-steer, $VIP1 alone) is valid"
  else
    bad "R: kapkan edge -check on edge-2's ExaBGP configuration: $(tr '\n' ' ' < "$W/check-2.out")"
  fi
  edge_kill 2 TERM; edge_start 2
  # 2-3. ExaBGP, its API process and the check it runs; ExaBGP starts as
  # root with the shipped env and drops to its own user.
  r_files
  t_x=$EPOCHREALTIME
  ip netns exec edge2 exabgp --env /etc/exabgp/exabgp.env "$W/exabgp-e2.conf" >> "$W/exabgp.log" 2>&1 &
  EXA_PID=$!
  BFB_WRAPPER=$W/exabgp-steer.log
  if wait_est e2 15; then ok "R: ExaBGP on edge-2 is Established with the router"; else bad "R: ExaBGP on edge-2 not Established within 15 s: $(tail -3 "$W/exabgp.log" | tr '\n' ' ')"; fi
  t=$(fib_wait "$VIP1" "has:$E2" "$t_x" 20)
  numrec R r_join_s "$(sd "$t_x" "$t")" s
  line=$(until_ok 5 grep -m1 ' sent=' "$W/exabgp-steer.log")
  if [ -n "$t" ] && [[ $line == *" sent=announced rc=0 ack=done "* ]]; then
    ok "R: ExaBGP announced $VIP1 on kapkan edge's verdict: the router's FIB has edge-2 $(sd "$t_x" "$t") s after ExaBGP's start; the wrapper: $line"
  else
    bad "R: ExaBGP's announce: the FIB at ${t:-never}; the wrapper's first line '${line:-none}' (want sent=announced rc=0 ack=done)"
  fi
  r_steer "$W/r-first.out" "$W/r-first.err"
  numrec R r_first_steer_line "$(awk 'NR == 1' "$W/r-first.out")" text
  # 4. R.C: nginx dies: kapkan edge withdraws, -steer exits 100, ExaBGP
  # withdraws; nginx back: the same rejoin as through bird. kapkan edge on
  # edge-2 restarted in step 1 and answers 425 until ten ok ticks have passed;
  # a kill inside those ten ticks is a withdrawal from unknown, which starts
  # no hold-down, and -steer would answer it from its own evaluation. R.C
  # starts from the daemon's own announce.
  until_ok 20 snap_is 2 "$VIP1" 200 announce >/dev/null ||
    bad "R.C: edge-2's /steer for $VIP1 is not 200 announce 20 s after ExaBGP's start: $(steer_snap 2 "$VIP1")"
  fresh_holddown 2
  t_k=$EPOCHREALTIME
  nginx_kill 2
  t=$(fib_wait "$VIP1" "gone:$E2" "$t_k" 10)
  numchk R r_kill_to_fib "$(msd "$t_k" "$t")" ms '<=6000' "R.C: nginx dead on edge-2: ExaBGP withdraws $VIP1 from the router's FIB"
  if until_ok 3 lq_first stamped "$W/exabgp-steer.log" "$t_k" inf '^sent=withdrawn rc=100 ack=done ' >/dev/null; then
    ok "R.C: the wrapper sent the withdraw on exit 100 and ExaBGP acked it (sent=withdrawn rc=100 ack=done)"
  else
    bad "R.C: no 'sent=withdrawn rc=100 ack=done' in the wrapper's log since the kill"
  fi
  snap=$(until_ok 5 snap_is 2 "$VIP1" 503 withdraw)
  hu=$(awk '{ print $5 }' <<< "$snap")
  nginx_start 2; wait_nginx 2
  t_back=$(wait_listen 2 1 5)
  t_add=$(fib_wait "$VIP1" "has:$E2" "${t_back:-$t_k}" 40)
  if rejoin_ok "$t_add" "$hu" "$t_back"; then
    ok "R.C: edge-2 rejoined through ExaBGP $(ms "$t_back" "$t_add") ms after nginx returned, as the hold-down and the ten ticks allow"
  else
    bad "R.C: edge-2's rejoin through ExaBGP: FIB at ${t_add:-never}, hold-down until ${hu:-unknown}, nginx back at ${t_back:-never}"
  fi
  numrec R r_back_to_fib "$(msd "$t_back" "$t_add")" ms
  if until_ok 3 lq_first stamped "$W/exabgp-steer.log" "${t_back:-$t_k}" inf '^sent=announced rc=0 ack=done ' >/dev/null; then
    ok "R.C: ...and the wrapper sent the announce on exit 0 (sent=announced rc=0 ack=done)"
  else
    bad "R.C: no 'sent=announced rc=0 ack=done' in the wrapper's log since nginx returned"
  fi
  # 5. R.F: kapkan edge dead for a minute: -steer answers from its own
  # evaluation, nginx serves, and nothing moves.
  fresh_holddown 2
  until_ok 70 hold_over 2 "$VIP1" || bad "R.F: $VIP1's hold-down still runs on edge-2"
  bfb_begin R-F "$VIP1"
  t=$EPOCHREALTIME
  edge_kill 2 KILL
  sleep_until "$(tadd "$t" 30)"
  r_steer "$W/r-dead.out" "$W/r-dead.err"; rc=$?
  line=$(awk 'NR == 1' "$W/r-dead.out")
  if [ "$rc" = 0 ] && [[ $line == "$VIP1 announce "*"source=local" ]]; then
    ok "R.F: with kapkan edge dead 30 s, -steer as exabgp answers from its own evaluation: $line"
  else
    bad "R.F: -steer as exabgp with kapkan edge dead: exit $rc, '$line' (want exit 0 and '$VIP1 announce ... source=local')"
  fi
  numrec R r_dead_steer_line "$line" text
  numrec R r_dead_steer_stderr "$(tr '\n' ' ' < "$W/r-dead.err")" text
  sleep_until "$(tadd "$t" 60)"
  edge_start 2
  snooze 15
  bfb_end R-F
  # 6. Five of arm H's causes, on the ExaBGP path.
  for c in lever origin_stop brain_kill doc_refused pidfile; do r_h_case "$c"; done
  # 7. The end of the run: ExaBGP and its wrapper stop.
  exa_stop
  BFB_WRAPPER=""
}

# ================================================================ arms A B D F H O P Q
# Functions only: main runs the arms in their fixed order.

# Epoch comparisons, in awk (double precision keeps the microseconds). Each
# fails on an operand that is not a number, so a measurement that never
# happened (empty, or `none` from sd and msd) never passes a bound.
f_cmp() {
  awk -v o="$1" -v x="${2:-}" -v y="${3:-}" 'BEGIN {
    if (x !~ /^-?[0-9]+(\.[0-9]+)?$/ || y !~ /^-?[0-9]+(\.[0-9]+)?$/) exit 1
    x += 0; y += 0
    if (o == "le") exit !(x <= y)
    if (o == "lt") exit !(x < y)
    if (o == "ge") exit !(x >= y)
    if (o == "gt") exit !(x > y)
    exit 1
  }'
}
f_le() { f_cmp le "$@"; }
f_lt() { f_cmp lt "$@"; }
f_ge() { f_cmp ge "$@"; }
f_gt() { f_cmp gt "$@"; }
f_max() { if f_ge "$1" "$2"; then echo "$1"; else echo "$2"; fi; }
f_min() { if f_le "$1" "$2"; then echo "$1"; else echo "$2"; fi; }
# absdiff X Y — |X - Y|, or nothing when either is not a number.
absdiff() {
  awk -v a="${1:-}" -v b="${2:-}" 'BEGIN {
    if (a !~ /^-?[0-9]+(\.[0-9]+)?$/ || b !~ /^-?[0-9]+(\.[0-9]+)?$/) exit 1
    d = a - b; printf "%.3f\n", (d < 0 ? -d : d)
  }'
}
# left END — the seconds from now until the epoch END (0 once it has passed).
left() { awk -v e="$1" -v t="$EPOCHREALTIME" 'BEGIN { d = e - t; printf "%.3f\n", (d > 0 ? d : 0) }'; }
# poll SECS CMD... — CMD's first non-empty output within SECS seconds (CMD
# runs every 0.2 s, in a subshell); nothing and rc 1 when it never gives one.
poll() {
  local end r
  end=$(after "$1"); shift
  while :; do
    r=$("$@" 2>/dev/null)
    [ -n "$r" ] && { printf '%s\n' "$r"; return 0; }
    past "$end" && return 1
    sleep 0.2
  done
}
# until_true SECS CMD... — the epoch at which CMD first succeeded, tried every
# 0.2 s for up to SECS seconds (at least once); nothing and rc 1 when it never
# did. CMD runs in this shell, so the readings it leaves (SR_CODE, SR_BODY)
# describe its last try.
until_true() {
  local end
  end=$(after "$1"); shift
  while :; do
    "$@" && { echo "$EPOCHREALTIME"; return 0; }
    past "$end" && return 1
    sleep 0.2
  done
}

# Readings. hz_is N EXPR, inv_is NODE EXPR, inv_now_is EXPR: EXPR (jt) is true
# on node N's /healthz, on the inventory's node NODE, on the whole inventory.
# inv_get keeps one inventory read in INV; invx NODE EXPR evaluates on it (n:
# the node, {} when absent).
hz_is()      { [ "$(hz "$1" "$2")" = true ]; }
inv_is()     { [ "$(inv_node "$1" "$2")" = true ]; }
inv_now_is() { [ "$(inv_now "$1")" = true ]; }
inv_get()    { INV=$(api op "$B/edge/nodes"); }
invx()       { jt "(lambda n: $2)(([x for x in d.get('nodes', []) if x.get('name') == '$1'] + [{}])[0])" <<< "$INV"; }
# hcode_is N CODE, uget_is N "CODE NODE", vget_is PATH "CODE NODE": one
# request answers exactly that.
hcode_is() { [ "$(hcode "$1")" = "$2" ]; }
uget_is()  { [ "$(uget "$1")" = "$2" ]; }
vget_is()  { [ "$(vget "$1")" = "$2" ]; }
# shim_first N birdc|curl RE T0 — the first shim call matching RE at or after
# T0: its epoch, or nothing (rc 1).
shim_first() { local t; t=$(shim_times "$1" "$2" "$3" "$4" inf | head -1); [ -n "$t" ] && echo "$t"; }
# steer_line — the last rig read of /steer as "CODE VERDICT REASON".
steer_line() { echo "$SR_CODE $(jt "d.get('verdict', '') + ' ' + d.get('reason', '')" <<< "$SR_BODY")"; }
# announcing NODES — every node in NODES ("1 2") answers 200 announce ok for
# both addresses; SR_CODE and SR_BODY keep the first read that did not.
announcing() {
  local n a
  for n in $1; do for a in "$VIP1" "$VIP2"; do steer_is "$n" "$a" 200 announce ok || return 1; done; done
}
# n200node FILE — the lines of a batch that are a 200 attributed to a node.
n200node() { awk '$1 == "200" && ($2 == "edge-1" || $2 == "edge-2")' "$1" 2>/dev/null | wc -l | tr -d ' '; }
# cert_wait N T0 ZONE END — node N's `certificate issued` record for ZONE at
# or after T0, waited for until the epoch END: its epoch and rc 0; rc 1 at
# once on a `certificate order failed` record for ZONE (a failed order is
# retried only after a long backoff, so waiting on proves nothing); rc 2 when
# END passed.
cert_wait() {
  local t
  while :; do
    t=$(nlog_first "$1" "$2" 'certificate issued' zone="$3") && { echo "$t"; return 0; }
    nlog_first "$1" "$2" 'certificate order failed' zone="$3" >/dev/null && return 1
    past "$4" && return 2
    sleep 1
  done
}

# ================================================================ ARM A
arm_A() {
  say "ARM A — watch mode and steering off (edge-2)"
  local t tcs t0 td rc n t1 t2 tk p out
  # 1. The positive control for everything below: a live consumer runs birdc
  # for every definite answer, every period, and the shim records each call.
  t=$EPOCHREALTIME; sleep 5
  n=$(shim_count 2 birdc '' "$t" "$(tadd "$t" 5)")
  numchk A a_live_birdc_calls_5s "$n" count '>=6' "edge-2's live consumer called birdc over 5 s (the shim records each call)"
  # 2. Watch mode: DRY=1 reads the verdicts and runs no birdc at all.
  consumer_stop 2
  tcs=$EPOCHREALTIME
  if ! consumer_start 2 1; then
    bad "precondition: edge-2's consumer did not start in watch mode (no start line with dry=1); the rest of A is skipped"
    return 1
  fi
  ok "edge-2's consumer restarted in watch mode: its start line says dry=1"
  # The drain below changes edge-2's verdict for the second address on
  # purpose: the window expects exactly that one change to drain.
  BFB_DRAIN_OK="2/$VIP2"
  bfb_begin A-dry "$VIP1" "$VIP2"
  t0=$EPOCHREALTIME
  # 3. -wait on a dry reader: exit 10, naming the reader and its mode.
  td=$EPOCHREALTIME
  kedge 2 -s drain -vip "$VIP2" -reason e7-A -wait > "$W/a-wait.out" 2>&1; rc=$?
  numchk A a_dry_wait_exit "$rc" text '=10' "-s drain -wait with only a dry consumer reading: its exit code"
  if grep -qxF "kapkan edge: drained $VIP2 (reason \"e7-A\")" "$W/a-wait.out" &&
     grep -qE "^kapkan edge: $VIP2_RE: drain read by kapkan-steer-bird in dry mode only, last at [0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z: it logs what it would do and changes nothing\$" "$W/a-wait.out"; then
    ok "-wait says the drain was read only by kapkan-steer-bird in dry mode, which changes nothing"
  else
    bad "-s drain -wait output: $(tr '\n' '|' < "$W/a-wait.out")"
  fi
  # 4. The dry consumer read the drain and says what it would do.
  t=$(poll 5 clog_first 2 "^<5>would_withdraw $VIP2_RE protocol=vip_8 cause=kapkan verdict=drain reason=drained\$" "$td")
  if f_le "$t" "$(tadd "$td" 5)"; then
    ok "the dry consumer logged would_withdraw $VIP2 (verdict drain) $(ms "$td" "$t") ms after the drain"
  else
    bad "no would_withdraw line for $VIP2 within 5 s of the drain"
  fi
  if clog_first 2 "^<5>would_announce $VIP1_RE protocol=vip_7 reason=ok\$" "$tcs" >/dev/null; then
    ok "…and would_announce $VIP1 since its start"
  else
    bad "no would_announce line for $VIP1 since the dry consumer started"
  fi
  # 5. The brain's inventory names the dry reader.
  if until_true 5 inv_is edge-2 "n.get('steering', {}).get('consumer') == {'name': 'kapkan-steer-bird', 'dry': True} and n.get('report', {}).get('steering', {}).get('consumer', {}).get('dry') is True and any(r.get('address') == '$VIP2' and r.get('verdict') == 'drain' and r.get('reason') == 'drained' for r in n.get('steering', {}).get('requested', []))" >/dev/null; then
    ok "the inventory shows edge-2's reader as kapkan-steer-bird in dry mode, and $VIP2 requested drain drained"
  else
    bad "the inventory's edge-2 steering: $(inv_node edge-2 "n.get('steering')")"
  fi
  # 6. Twelve seconds of watch mode: not one birdc call, no bird state read.
  sleep_until "$(tadd "$t0" 12)"
  n=$(shim_count 2 birdc '' "$tcs" "$EPOCHREALTIME")
  numchk A a_dry_birdc_calls "$n" count '=0' "birdc calls by the dry consumer since its start"
  n=$(clog_count 2 '^<[46]>bird ' "$tcs" "$EPOCHREALTIME")
  if [ "$n" = 0 ]; then ok "the dry consumer read no bird state (no bird line since its start)"; else bad "the dry consumer logged $n bird line(s)"; fi
  bfb_end A-dry
  BFB_DRAIN_OK=""
  # 7. Back to live: the drain lifted, bird untouched all along.
  kedge 2 -s undrain -vip "$VIP2" > "$W/a-undrain.out" 2>&1; rc=$?
  if [ "$rc" = 0 ]; then ok "-s undrain -vip $VIP2 exits 0"; else bad "-s undrain -vip $VIP2: rc $rc, $(tr '\n' '|' < "$W/a-undrain.out")"; fi
  # The undrain only removes the drain file. kapkan edge sees that at its next
  # tick, which publishes once its probes are done (within 0.9 s), so /steer
  # can serve the drain for up to two seconds more, and a live consumer
  # started inside them would rightly withdraw, touching bird. A lifted drain
  # starts over (425 unknown starting until ten ok ticks): the live consumer
  # starts once that is published.
  if until_true 5 steer_is 2 "$VIP2" 425 unknown starting >/dev/null; then
    ok "the lifted drain is published: /steer $VIP2 on edge-2 answers 425 unknown starting"
  else
    bad "/steer $VIP2 on edge-2 is not 425 unknown starting within 5 s of the undrain: $(steer_line)"
  fi
  consumer_stop 2
  tk=$EPOCHREALTIME
  consumer_start 2 0 || bad "edge-2's consumer did not start live again"
  if until_true 15 steer_is 2 "$VIP2" 200 announce ok >/dev/null; then
    ok "/steer $VIP2 on edge-2 answers 200 announce again"
  else
    bad "/steer $VIP2 on edge-2 is not back to 200 announce in 15 s: $(steer_line)"
  fi
  if poll 5 clog_first 2 "^<6>announce $VIP2_RE protocol=vip_8 reason=ok bird=already_enabled\$" "$tk" >/dev/null; then
    ok "the live consumer found vip_8 already enabled: bird was never touched"
  else
    bad "no '<6>announce $VIP2 … bird=already_enabled' line from the live consumer"
  fi
  # 8. Steering off: GET /steer answers 404, the consumer holds, -steer exits 102.
  bfb_begin A-off "$VIP1" "$VIP2"
  edge_yaml 2 off
  if edge_check 2; then ok "the steering-off edge.yaml passes -check"; else bad "-check on the steering-off edge.yaml: $(tr '\n' '|' < "$W/check-2.out")"; fi
  edge_kill 2 TERM
  tk=$EPOCHREALTIME
  edge_start 2
  t1=$(until_true 15 hcode_is 2 200)
  if [ -n "$t1" ]; then
    ok "kapkan edge with steering off is healthy ($(sd "$tk" "$t1") s after its start)"
  else
    bad "kapkan edge with steering off: /healthz $(hcode 2) after 15 s"; t1=$EPOCHREALTIME
  fi
  steer_read 2 "$VIP1"
  if [ "$SR_CODE" = 404 ] && [ "$SR_BODY" = '{"error":"steering is off on this node"}' ]; then
    ok "GET /steer answers 404 {\"error\":\"steering is off on this node\"}"
  else
    bad "GET /steer with steering off: $SR_CODE $SR_BODY"
  fi
  for p in "$VIP1_RE vip_7" "$VIP2_RE vip_8"; do
    t=$(poll 4 clog_first 2 "^<4>hold ${p% *} protocol=${p#* } http=404 msg=\"steering is off on this node\"\$" "$tk")
    if f_le "$t" "$(tadd "$t1" 3)"; then ok "the consumer holds ${p#* } on the 404"; else bad "no 404 hold line for ${p#* } within 3 s of /healthz 200"; fi
  done
  out=$(kedge 2 -steer -vip "$VIP1" -consumer e7rig 2>"$W/a-steer.err"); rc=$?
  numchk A a_off_steer_exit "$rc" text '=102' "kapkan edge -steer with steering off: its exit code"
  if [ "$out" = "$VIP1 hold steering_off source=none" ]; then ok "-steer prints '$out'"; else bad "-steer with steering off printed '$out' (stderr: $(tr '\n' '|' < "$W/a-steer.err"))"; fi
  sleep_until "$(tadd "$t1" 15)"
  n=$(shim_count 2 birdc '' "$t1" "$EPOCHREALTIME")
  numchk A a_off_birdc_calls "$n" count '=0' "birdc calls by the live consumer while steering is off"
  # 9. Steering back on.
  edge_yaml 2 s0
  edge_check 2 || bad "-check on the s0 edge.yaml: $(tr '\n' '|' < "$W/check-2.out")"
  edge_kill 2 TERM
  t2=$EPOCHREALTIME
  edge_start 2
  if until_true 20 announcing 2 >/dev/null; then
    ok "with steering back on, /steer answers 200 announce for both addresses"
  else
    bad "steering back on: /steer did not answer 200 announce for both within 20 s ($(steer_line))"
  fi
  for p in "$VIP1_RE vip_7" "$VIP2_RE vip_8"; do
    if poll 5 clog_first 2 "^<6>announce ${p% *} protocol=${p#* } reason=ok bird=already_enabled\$" "$t2" >/dev/null; then
      ok "the consumer announces ${p#* } again and finds it already enabled"
    else
      bad "no '<6>announce … protocol=${p#* } … bird=already_enabled' line after steering came back"
    fi
  done
  bfb_end A-off
}

# ================================================================ ARM B
# slot TOKEN NODE BODY — the issuance slot, as a node's own token: hold it
# ({"zone":Z}) or give it back ({"zone":Z,"release":true}).
slot() { api "$1" "$B/edge/nodes/$2/acme/slot" -X POST -H 'Content-Type: application/json' -d "$3"; }
arm_B() {
  say "ARM B — bootstrap: a new address stays out until -s undrain -force; the second node joins by itself"
  local n a t T tf t_rel t_iss t_e2 t_cb t_sw t_sr t_cs t_fe t_from t_rls t_relb="" rc i s e good=0 fails=0 first=""
  local trail st last released="" restarts=0 fe ready v fp1 fp2 x
  # Preconditions: the slate is clean.
  if [ -z "$(ip -n rtr route show "$VIP1/32")" ] && [ -z "$(ip -n rtr route show "$VIP2/32")" ]; then
    ok "rtr has no route to either address before any node announces: nothing put one there"
  else
    bad "precondition: rtr already routes an address: $(ip -n rtr route show "$VIP1/32") / $(ip -n rtr route show "$VIP2/32")"
  fi
  for n in 1 2; do
    if poll 5 clog_first "$n" "^<4>hold status_listen=127\\.0\\.0\\.1:910$n owner=none\$" "$RUN_T0" >/dev/null; then
      ok "edge-$n's consumer runs and holds: nothing answers on 127.0.0.1:910$n yet"
    else
      bad "precondition: edge-$n's consumer has not logged its owner=none hold"
    fi
    if [ "$(ls -A "/var/lib/kapkan-edge$n")" = conf ] && [ -z "$(ls -A "/var/lib/kapkan-edge$n/conf")" ]; then
      ok "edge-$n's state directory holds nothing but the empty conf/: the node is born new"
    else
      bad "precondition: /var/lib/kapkan-edge$n is not empty: $(ls -A "/var/lib/kapkan-edge$n" | tr '\n' ' ')"
    fi
  done
  grep -q 'BEGIN CERTIFICATE' /tmp/pebble-root.crt 2>/dev/null || bad "precondition: Pebble's root is not in /tmp/pebble-root.crt"
  # 1. Hold shop.test's issuance slot as edge-2, so edge-1's first order waits
  # for it instead of failing into a long backoff.
  slot a2 edge-2 "{\"zone\":\"$ZONE\"}" > "$W/b-slot-e2.json"
  if [ "$(jx "d['granted']" < "$W/b-slot-e2.json")" = true ]; then ok "edge-2 holds $ZONE's issuance slot"; else bad "holding the slot as edge-2: $(cat "$W/b-slot-e2.json")"; fi
  # 2. edge-1 starts, new.
  if edge_check 1; then ok "edge-1's edge.yaml passes -check"; else bad "edge-1 -check: $(tr '\n' '|' < "$W/check-1.out")"; fi
  T=$EPOCHREALTIME
  edge_start 1
  if wait_eq 40 200 hcode 1; then ok "edge-1's /healthz is 200: a tested generation is live"; else bad "edge-1's /healthz is not 200 after 40 s ($(hcode 1))"; fi
  if poll 10 nlog_first 1 "$T" 'steering: this node is new: it stays drained (new_node) until every zone answers TLS with its certificate' >/dev/null; then
    ok "edge-1 logs that it is new and stays drained until every zone answers TLS with its certificate"
  else
    bad "edge-1 did not log its new-node line"
  fi
  t=$(poll 30 nlog_first 1 "$T" 'issuance slot held by another node; waiting' zone="$ZONE")
  if [ -n "$t" ]; then ok "edge-1 waits for $ZONE's slot ($(sd "$T" "$t") s after its start)"; else bad "edge-1 logged no slot wait for $ZONE within 30 s"; fi
  if poll 30 blog_first "$T" 'edge acme slot requested' node=edge-1 zone="$ZONE" granted=false holder=edge-2 >/dev/null; then
    ok "the brain refused edge-1 the slot and named edge-2 as its holder"
  else
    bad "no 'edge acme slot requested' line for edge-1 with granted=false holder=edge-2"
  fi
  # 3. A new address does not join by itself: twenty one-second samples.
  for i in $(seq 1 20); do
    s=$EPOCHREALTIME
    for a in "$VIP1" "$VIP2"; do
      steer_read 1 "$a"
      v=$(jt "d.get('verdict') == 'drain' and d.get('reason') == 'new_node' and d['inputs']['gates']['generation_live'] is True and d['inputs']['gates']['zones'] >= 1 and d['inputs']['gates']['drain_known'] is True and d['inputs']['probe'] == 'ok'" <<< "$SR_BODY")
      if [ "$SR_CODE" != 503 ] || [ "$v" != true ]; then fails=$((fails + 1)); [ -n "$first" ] || first="$a at +$(sd "$T" "$s") s: $SR_CODE $SR_BODY"; fi
      if [ -n "$(ip -n rtr route show "$a/32")" ]; then fails=$((fails + 1)); [ -n "$first" ] || first="rtr routes $a: $(ip -n rtr route show "$a/32")"; fi
    done
    x=$(hz 1 "d['steering']['first_entry']['pending']")
    if [ "$x" != yes ]; then fails=$((fails + 1)); [ -n "$first" ] || first="first_entry.pending is '$x'"; fi
    sleep_until "$(tadd "$s" 1)"
  done
  if [ "$fails" = 0 ]; then
    ok "for 20 s both addresses on edge-1 answer 503 drain new_node with the gates open and the probe ok, the first entry pending, and rtr routes neither: the drain alone holds them out"
  else
    bad "the new node while drained: $fails failed reading(s); the first: $first"
  fi
  numrec B b_new_node_observed_s 20 s
  for x in "$VIP1_RE vip_7" "$VIP2_RE vip_8"; do
    if clog_first 1 "^<6>withdraw ${x% *} protocol=${x#* } cause=kapkan verdict=drain reason=new_node bird=already_disabled\$" "$T" >/dev/null; then
      ok "edge-1's consumer keeps ${x#* } out: drain new_node, already disabled"
    else
      bad "no '<6>withdraw … protocol=${x#* } … reason=new_node bird=already_disabled' line from edge-1's consumer"
    fi
  done
  # 4. The plain undrain refuses.
  kedge 1 -s undrain > "$W/b-undrain.out" 2>&1; rc=$?
  if [ "$rc" = 1 ] && grep -q '^kapkan edge: node stays drained: its first entry is pending: ' "$W/b-undrain.out"; then
    ok "a plain -s undrain refuses (exit 1): the node stays drained while its first entry is pending"
  else
    bad "plain -s undrain on the new node: rc $rc, $(tr '\n' '|' < "$W/b-undrain.out")"
  fi
  # 5. -force lifts it; the first node joins in ten ok ticks.
  tf=$EPOCHREALTIME
  kedge 1 -s undrain -force > "$W/b-force.out" 2>&1; rc=$?
  if [ "$rc" = 0 ] && grep -qxF 'kapkan edge: lifted the new-node drain by hand' "$W/b-force.out"; then
    ok "-s undrain -force lifts the new-node drain by hand"
  else
    bad "-s undrain -force: rc $rc, $(tr '\n' '|' < "$W/b-force.out")"
  fi
  trail=""; last=""
  for i in $(seq 1 80); do
    steer_read 1 "$VIP1"; st=$(steer_line)
    [ "$st" = "$last" ] || { trail="${trail:+$trail > }$st"; last=$st; }
    [ "$st" = "200 announce ok" ] && break
    sleep 0.25
  done
  # A read taken in the instant before the lift took effect may still show
  # the drain: that one leading state is allowed, nothing else.
  case $trail in
    "425 unknown starting > 200 announce ok" | "503 drain new_node > 425 unknown starting > 200 announce ok")
      ok "/steer $VIP1 on edge-1 turned 425 unknown starting, then 200 announce ok" ;;
    *) bad "/steer $VIP1 on edge-1 after the forced lift: $trail" ;;
  esac
  for x in "$VIP1_RE vip_7" "$VIP2_RE vip_8"; do
    if poll 5 clog_first 1 "^<5>announce ${x% *} protocol=${x#* } reason=ok bird=enabled\$" "$tf" >/dev/null; then
      ok "edge-1's consumer enables ${x#* } in bird"
    else
      bad "no '<5>announce … protocol=${x#* } reason=ok bird=enabled' line from edge-1's consumer"
    fi
  done
  for a in "$VIP1" "$VIP2"; do
    t=$(fib_wait "$a" "has:$E1" "$tf" 20)
    numchk B "b_force_to_fib_vip${a##*.}" "$(msd "$tf" "$t")" ms '[9000,13000]' "-s undrain -force → rtr's FIB has edge-1 for $a"
  done
  if nlog_vc 1 "$VIP1" '*' announce ok "$tf" >/dev/null && nlog_vc 1 "$VIP2" '*' announce ok "$tf" >/dev/null; then
    ok "the slog matcher finds a real verdict change: edge-1's to=announce for both addresses"
  else
    bad "the slog matcher found no to=announce change on edge-1: every later 'no such change' check would hold vacuously"
  fi
  # 6. The slot released, edge-1 issues; the CA validates through the route,
  # which points at edge-1 alone.
  t_rel=$EPOCHREALTIME
  slot a2 edge-2 "{\"zone\":\"$ZONE\",\"release\":true}" >/dev/null
  if poll 5 blog_first "$t_rel" 'edge acme slot released' node=edge-2 zone="$ZONE" >/dev/null; then ok "edge-2's hold on the slot is released"; else bad "no 'edge acme slot released' line for edge-2"; fi
  t_iss=$(cert_wait 1 "$t_rel" "$ZONE" "$(tadd "$t_rel" 90)"); rc=$?
  [ "$rc" = 1 ] && bad "edge-1's order for $ZONE failed (a failed order is retried only after a long backoff)"
  numchk B b_slot_release_to_issued "$(sd "$t_rel" "$t_iss")" s '<=90' "the slot released → edge-1's certificate for $ZONE"
  if until_true 15 vget_is hello "200 edge-1" >/dev/null; then
    ok "the zone answers 200 through the address, from edge-1"
  else
    bad "through the address after edge-1's certificate: '$(vget hello)'"
  fi
  # 7. The slot held again, now as edge-1; edge-2 starts, new.
  slot a1 edge-1 "{\"zone\":\"$ZONE\"}" > "$W/b-slot-e1.json"
  if [ "$(jx "d['granted']" < "$W/b-slot-e1.json")" = true ]; then ok "edge-1 holds $ZONE's issuance slot"; else bad "holding the slot as edge-1: $(cat "$W/b-slot-e1.json")"; fi
  if edge_check 2; then ok "edge-2's edge.yaml passes -check"; else bad "edge-2 -check: $(tr '\n' '|' < "$W/check-2.out")"; fi
  t_e2=$EPOCHREALTIME
  edge_start 2
  if poll 15 nlog_first 2 "$t_e2" 'steering: this node is new: it stays drained (new_node) until every zone answers TLS with its certificate' >/dev/null; then
    ok "edge-2 logs that it is new and stays drained"
  else
    bad "edge-2 did not log its new-node line"
  fi
  if until_true 15 steer_is 2 "$VIP1" 503 drain new_node >/dev/null; then ok "/steer on edge-2 answers 503 drain new_node"; else bad "/steer on edge-2: $(steer_line)"; fi
  if until_true 15 hz_is 2 "d['steering']['first_entry']['zones'] == 2" >/dev/null; then ok "edge-2's first entry counts its two zones"; else bad "edge-2's first_entry: $(hz 2 "d.get('steering', {}).get('first_entry')")"; fi
  # 8. One certificate of two is not enough: nodeb.test comes first (it
  # resolves straight to edge-2), shop.test waits behind edge-1's hold.
  t_cb=$(cert_wait 2 "$t_e2" "$ZONEB" "$(after 60)")
  t_sw=$(nlog_first 2 "$t_e2" 'issuance slot held by another node; waiting' zone="$ZONE")
  if [ -z "$t_cb" ] || { [ -n "$t_sw" ] && f_lt "$t_sw" "$t_cb"; }; then
    t_relb=$EPOCHREALTIME; released=yes
    slot a1 edge-1 "{\"zone\":\"$ZONE\",\"release\":true}" >/dev/null
    bad "the order this step relies on did not hold ($ZONEB issued at '${t_cb:-never}', the wait for $ZONE at '${t_sw:-never}'); edge-1's hold released at once"
    num B b_one_cert_interval order_not_held text FAIL -
    num B b_one_cert_samples none count FAIL '>=15'
  else
    ok "edge-2 has $ZONEB's certificate ($(sd "$t_e2" "$t_cb") s after its start)"
    # Sampled once a second from that moment until shop.test's certificate
    # (or a failed order, for step 9's restart); edge-1's hold is released
    # 20 s in.
    t_rls=$(tadd "$t_cb" 20)
    while :; do
      s=$EPOCHREALTIME
      nlog_first 2 "$t_e2" 'certificate issued' zone="$ZONE" >/dev/null && break
      nlog_first 2 "$t_e2" 'certificate order failed' zone="$ZONE" >/dev/null && break
      if [ -z "$released" ] && f_ge "$s" "$t_rls"; then
        t_relb=$s; released=yes
        slot a1 edge-1 "{\"zone\":\"$ZONE\",\"release\":true}" >/dev/null
        if poll 5 blog_first "$t_relb" 'edge acme slot released' node=edge-1 zone="$ZONE" held=true >/dev/null; then
          ok "edge-1's hold released $(sd "$t_cb" "$t_relb") s after $ZONEB's certificate (the brain had held it: held=true)"
        else
          bad "no 'edge acme slot released' line for edge-1 with held=true"
        fi
        continue
      fi
      [ -n "$released" ] && f_gt "$s" "$(tadd "$t_relb" 120)" && break
      e=""
      for a in "$VIP1" "$VIP2"; do steer_is 2 "$a" 503 drain new_node || e="${e:-/steer $a: $(steer_line)}"; done
      fe=$(hz 2 "' '.join(str(x) for x in [d['steering']['first_entry']['pending'], d['steering']['first_entry']['zones'], d['steering']['first_entry']['ready'], '$ZONE' in d['steering']['first_entry'].get('missing', [])])")
      ready=$(awk '{print $3}' <<< "$fe")
      case $fe in
        "yes 2 0 True" | "yes 2 1 True") ;;
        *) [ -n "$e" ] || e="first_entry: '$fe'" ;;
      esac
      if [ "$ready" = 0 ] && f_ge "$s" "$(tadd "$t_cb" 5)"; then
        [ -n "$e" ] || e="first_entry.ready still 0 more than 5 s after the $ZONEB certificate"
      fi
      for a in "$VIP1" "$VIP2"; do case ",$(fib_nhs "$a")," in *",$E2,"*) e="${e:-rtr routes $a to edge-2}" ;; esac; done
      nlog_first 2 "$t_e2" 'steering: first entry complete; the new-node drain is lifted' >/dev/null && e="${e:-the first entry completed}"
      # A sample taken once shop.test's certificate is in is no sample of
      # "one certificate of two": it is dropped, and the sampling ends.
      nlog_first 2 "$t_e2" 'certificate issued' zone="$ZONE" >/dev/null && break
      if [ -n "$e" ]; then
        fails=$((fails + 1)); [ -n "$first" ] || first="+$(sd "$t_cb" "$s") s: $e"
      elif [ "$ready" = 1 ]; then
        good=$((good + 1))
      fi
      sleep_until "$(tadd "$s" 1)"
    done
    t_sw=$(nlog_first 2 "$t_e2" 'issuance slot held by another node; waiting' zone="$ZONE")
    if f_le "$t_sw" "$(tadd "$t_cb" 5)"; then ok "…then edge-2 waits for $ZONE's slot ($(sd "$t_cb" "$t_sw") s later)"; else bad "no slot wait for $ZONE within 5 s of $ZONEB's certificate (first at '${t_sw:-never}')"; fi
    t_sr=$(blog_first "$t_e2" 'edge acme slot requested' node=edge-2 zone="$ZONE" granted=false holder=edge-1)
    if f_le "$t_sr" "$(tadd "$t_cb" 5)"; then
      ok "the brain refused edge-2 the slot and named edge-1 as its holder"
    else
      bad "no 'edge acme slot requested' line for edge-2 with granted=false holder=edge-1 within 5 s of $ZONEB's certificate (first at '${t_sr:-never}')"
    fi
    numchk B b_one_cert_samples "$good" count '>=15' "seconds edge-2 was seen held drained with one certificate of two"
    if [ "$fails" = 0 ]; then
      ok "while edge-2 held one certificate of two it stayed drained new_node, its first entry pending with $ZONE missing, and out of rtr's FIB"
    else
      bad "edge-2 with one certificate of two: $fails failed sample(s); the first: $first"
    fi
  fi
  if [ -z "$released" ]; then
    t_relb=$EPOCHREALTIME; released=yes
    slot a1 edge-1 "{\"zone\":\"$ZONE\",\"release\":true}" >/dev/null
  fi
  # 9. shop.test's certificate, validated through edge-1 by fan-out while the
  # route still points there; one restart allowed after a lost fan-out race
  # (the new-node drain file survives it, the in-memory backoff does not).
  t_from=$t_e2
  while :; do
    t_cs=$(cert_wait 2 "$t_from" "$ZONE" "$(tadd "$t_relb" 120)"); rc=$?
    { [ "$rc" = 1 ] && [ "$restarts" = 0 ]; } || break
    info "edge-2's order for $ZONE failed (the fan-out lost its race with the CA's validation): restarting edge-2 once"
    restarts=1
    edge_kill 2 TERM
    t_from=$EPOCHREALTIME; t_relb=$t_from
    edge_start 2
  done
  [ "$rc" = 1 ] && bad "edge-2's order for $ZONE failed again after its one restart"
  numchk B b_fanout_retries "$restarts" count '<=1' "edge-2 restarts after a lost fan-out race"
  numrec B b_cert_gap_s "$(sd "$t_cb" "$t_cs")" s
  if [ -n "$t_cs" ]; then
    ok "edge-2 has $ZONE's certificate"
    t=$(fib_first "$VIP1" "has:$E2" "$t_e2")
    if [ -z "$t" ] || f_ge "$t" "$t_cs"; then
      ok "rtr routed $VIP1 to edge-1 alone until edge-2 had its certificate: edge-1 answered edge-2's challenge"
    else
      bad "rtr routed $VIP1 to edge-2 at $t, before edge-2's $ZONE certificate"
    fi
    if blog_first "$t_e2" 'edge acme challenge published' node=edge-2 zone="$ZONE" >/dev/null; then ok "the brain fanned out edge-2's challenge for $ZONE"; else bad "no 'edge acme challenge published' line for edge-2 and $ZONE"; fi
  else
    bad "edge-2 has no $ZONE certificate within 120 s of the release"
  fi
  # 10. The first entry completes after the second certificate, by itself.
  t_fe=""
  [ -n "$t_cs" ] && t_fe=$(poll 40 nlog_first 2 "$t_e2" 'steering: first entry complete; the new-node drain is lifted')
  v=$(sd "$t_cs" "$t_fe")
  if f_gt "$v" 0 && f_le "$v" 30; then
    ok "edge-2's first entry completed $v s after its last certificate (0,30]"
    num B b_fe_after_cert_s "$v" s PASS '(0,30]'
  else
    bad "edge-2's first entry: '${t_fe:-never}' against its last certificate '${t_cs:-never}': b_fe_after_cert_s = $v s, needs (0,30]"
    num B b_fe_after_cert_s "$v" s FAIL '(0,30]'
  fi
  for a in "$VIP1" "$VIP2"; do
    t=""
    [ -n "$t_fe" ] && t=$(fib_wait "$a" "has:$E2" "$t_fe" 20)
    numchk B "b_first_entry_to_fib_vip${a##*.}" "$(msd "$t_fe" "$t")" ms '[9000,13000]' "first entry complete → rtr's FIB has edge-2 for $a"
  done
  numrec B b_e2_first_entry "$(sd "$t_e2" "$t_fe")" s
  # 11. Two nodes, two certificates, the v1.8 watch, and S0.
  fp1=$(fp "$E1"); fp2=$(fp "$E2")
  if [ -n "$fp1" ] && [ -n "$fp2" ] && [ "$fp1" != "$fp2" ]; then
    ok "the two nodes serve different leaf certificates for one name (per-node ACME)"
  else
    bad "leaf fingerprints: '$fp1' / '$fp2'"
  fi
  oldrule_start
  if assert_s0 20; then
    ok "the steady state holds: both nodes announce both addresses, every process the arms rely on runs"
  else
    bad "the steady state does not hold after the bootstrap: $S0_WHY; no arm can start from it"
    return 1
  fi
}

# ================================================================ ARM D
# steer_report_is N A CODE VERDICT TERMINATOR — one /steer read answers CODE
# VERDICT, its report saying the terminator is in that state.
steer_report_is() {
  steer_read "$1" "$2"
  [ "$SR_CODE" = "$3" ] && [ "$(jt "d.get('verdict') + ' ' + d['inputs']['report']['terminator']" <<< "$SR_BODY")" = "$4 $5" ]
}
d_gone_both() { steer_report_is 2 "$VIP1" 200 announce gone && steer_report_is 2 "$VIP2" 200 announce gone; }
arm_D() {
  say "ARM D — the nginx master SIGKILLed alone (edge-2): the workers serve, steering keeps the node announced"
  local m t_kill t a x t503="" good tc tg th out=0 open=""
  m=${NGINX_PID[2]:-}
  if [ -z "$m" ] || [ "$m" != "$(cat /tmp/edge2-nginx.pid 2>/dev/null)" ]; then
    bad "precondition: the recorded nginx master '$m' is not the pid file's '$(cat /tmp/edge2-nginx.pid 2>/dev/null)'; D is skipped"
    return 1
  fi
  bfb_begin D "$VIP1" "$VIP2"
  # 1. The master SIGKILLed alone and reaped; /healthz turns 503, timed from
  # the kill.
  t_kill=$EPOCHREALTIME
  kill -9 "$m"; wait "$m" 2>/dev/null
  if until_true 1 test ! -e "/proc/$m" >/dev/null; then ok "the master is gone and reaped"; else bad "/proc/$m still exists 1 s after SIGKILL"; fi
  while :; do
    hcode_is 2 503 && { t503=$EPOCHREALTIME; break; }
    past "$(tadd "$t_kill" 3)" && break
    sleep 0.05
  done
  numchk D d_healthz_503_ms "$(msd "$t_kill" "$t503")" ms '<=1500' "the master killed → edge-2's /healthz answers 503"
  # 2. The positive control: the workers still serve.
  good=0
  for x in $(seq 1 10); do uget_is 2 "200 edge-2" && good=$((good + 1)); done
  if [ "$good" = 10 ] && listen443 2; then
    ok "edge-2's workers still serve: 10 of 10 200s from edge-2, :443 listening"
  else
    bad "edge-2 after the master's death: $good of 10 200s, listening: $(listen443 2 && echo yes || echo no)"
  fi
  # 3. Steering keeps the node announced and says why; the brain sees it.
  if until_true "$(left "$(tadd "$t_kill" 3)")" d_gone_both >/dev/null; then
    ok "/steer on edge-2: 200 announce for both addresses, its report saying the terminator is gone"
  else
    bad "/steer on edge-2 within 3 s of the kill: $(steer_line), report $(jt "d.get('inputs', {}).get('report')" <<< "$SR_BODY")"
  fi
  if until_true "$(left "$(tadd "$t_kill" 4)")" inv_is edge-2 "n.get('report', {}).get('terminator', {}).get('alive') is False" >/dev/null; then
    ok "the inventory's copy of edge-2's report says its terminator is not alive"
  else
    bad "the inventory's edge-2 terminator: $(inv_node edge-2 "n.get('report', {}).get('terminator')")"
  fi
  # 4. The v1.8 rule withdraws a node that serves.
  sleep_until "$(tadd "$t_kill" 12)"
  t=$(oldrule_first 2 withdraw "$t_kill")
  numrec D d_oldrule_withdraw_ms "$(msd "$t_kill" "$t")" ms
  if f_le "$t" "$(tadd "$t_kill" 3)"; then ok "the v1.8 rule says withdraw on edge-2 within 3 s of the kill"; else bad "the v1.8 rule's first withdraw on edge-2: '${t:-none}'"; fi
  if x=$(oldrule_all 2 "$(tadd "$t_kill" 3)" "$(tadd "$t_kill" 12)" withdraw); then ok "the v1.8 rule keeps withdrawing a serving edge-2: $x"; else bad "the v1.8 rule on edge-2 after the kill: $x"; fi
  if x=$(oldrule_all 1 "$t_kill" "$(tadd "$t_kill" 12)" announce); then ok "…and announces edge-1: $x"; else bad "the v1.8 rule on edge-1: $x"; fi
  # 5. Both addresses serve; nothing moved.
  batch 40 tcp "$W/d-batch.txt"
  if serves200 "$W/d-batch.txt" 40; then ok "40 of 40 200s through the address ($(vmix "$W/d-batch.txt"))"; else bad "through the address: $(vmix "$W/d-batch.txt")"; fi
  bfb_end D
  # 6. Cleanup: every nginx process of edge-2 killed, a new master at once.
  # A withdrawal here is recorded (the outage it caused), never asserted; D
  # waits for the node to return so the next arm starts from S0.
  tc=$EPOCHREALTIME
  nginx_kill 2
  nginx_start 2
  wait_nginx 2 || bad "nginx on edge-2 did not restart"
  sleep 6
  for a in "$VIP1" "$VIP2"; do
    tg=$(fib_first "$a" "gone:$E2" "$tc") || continue
    th=$(fib_wait "$a" "has:$E2" "$tg" 30)
    if [ -n "$th" ]; then
      out=$(f_max "$out" "$(ms "$tg" "$th")")
      info "the cleanup's restart withdrew edge-2 for $a for $(ms "$tg" "$th") ms"
    else
      open="$open $a"
    fi
  done
  if [ -n "$open" ]; then
    info "the cleanup's restart withdrew edge-2 for$open, which did not return within 30 s"
    out=none
  fi
  numrec D d_cleanup_outage_ms "$out" ms
}

# ================================================================ ARM F
arm_F() {
  say "ARM F — kapkan edge dead on both nodes for a minute; a restart and a restart from a copy of the binary move nothing"
  local t_kill t_start n k x t v s good bmix="" all=yes tsw
  local -A th=()
  bfb_begin F "$VIP1" "$VIP2"
  # 1. kapkan edge killed on both nodes.
  t_kill=$EPOCHREALTIME
  edge_kill 1 KILL; edge_kill 2 KILL
  # 2. Each consumer holds once nothing answers on its read address.
  for n in 1 2; do
    t=$(poll 3 clog_first "$n" "^<4>hold status_listen=127\\.0\\.0\\.1:910$n owner=none\$" "$t_kill")
    if f_le "$t" "$(tadd "$t_kill" 3)"; then ok "edge-$n's consumer holds: nothing answers on 127.0.0.1:910$n"; else bad "no owner=none hold from edge-$n's consumer within 3 s"; fi
    th[$n]=${t:-$t_kill}
  done
  # 3. Fail-static: both nginx serve on their own, every 15 s for the minute.
  for k in 0 1 2 3; do
    sleep_until "$(tadd "$t_kill" $((3 + 15 * k)))"
    batch 40 tcp "$W/f-batch-$k.txt"
    s=$(n200node "$W/f-batch-$k.txt")
    serves200 "$W/f-batch-$k.txt" 40 || all=""
    bmix="${bmix:+$bmix,}$s/40"
    good=yes
    for n in 1 2; do { uget_is "$n" "200 edge-$n" && listen443 "$n"; } || good=""; done
    if [ -n "$good" ]; then
      ok "batch $((k + 1)): $s of 40 200s through the address; both nginx serve on their own"
    else
      bad "batch $((k + 1)): $(vmix "$W/f-batch-$k.txt"); a node's own nginx does not answer"
    fi
  done
  v=$bmix; [ -n "$all" ] && v=4x40/40
  if [ "$v" = 4x40/40 ]; then
    ok "serving with kapkan edge dead for a minute: f_batches = $v text (=4x40/40)"; num F f_batches "$v" text PASS '=4x40/40'
  else
    bad "serving with kapkan edge dead for a minute: f_batches = $v text, needs =4x40/40"; num F f_batches "$v" text FAIL '=4x40/40'
  fi
  # 4. The v1.8 rule withdraws both (no /healthz to answer).
  sleep_until "$(tadd "$t_kill" 60)"
  for n in 1 2; do
    if x=$(oldrule_all "$n" "$(tadd "$t_kill" 3)" "$(tadd "$t_kill" 60)" withdraw); then ok "the v1.8 rule withdraws a serving edge-$n: $x"; else bad "the v1.8 rule with kapkan edge dead: $x"; fi
  done
  # 5. The restart moves nothing: 425 starting, then announce, bird already enabled.
  t_start=$EPOCHREALTIME
  for n in 1 2; do
    v=$(shim_count "$n" birdc '' "${th[$n]}" "$t_start")
    if [ "$v" = 0 ]; then ok "edge-$n's consumer ran no birdc while it held"; else bad "edge-$n's consumer ran birdc $v time(s) while it held"; fi
  done
  numrec F f_dead_s "$(sd "$t_kill" "$t_start")" s
  edge_start 1; edge_start 2
  if t=$(until_true 20 announcing "1 2"); then
    ok "both nodes answer 200 announce again"
    numrec F f_start_to_announce "$(sd "$t_start" "$t")" s
  else
    bad "after the restart /steer is not 200 announce everywhere within 20 s"
    num F f_start_to_announce none s FAIL -
  fi
  for n in 1 2; do
    for x in "$VIP1_RE vip_7" "$VIP2_RE vip_8"; do
      t=$(poll 5 clog_first "$n" "^<6>hold ${x% *} protocol=${x#* } http=425 verdict=unknown reason=starting\$" "$t_start")
      v=$(poll 5 clog_first "$n" "^<6>announce ${x% *} protocol=${x#* } reason=ok bird=already_enabled\$" "$t_start")
      if f_lt "$t" "$v"; then
        ok "edge-$n's consumer held ${x#* } on 425 starting, then found it already enabled"
      else
        bad "edge-$n's consumer on ${x#* } after the restart: hold at '${t:-none}', announce at '${v:-none}'"
      fi
    done
  done
  # 6. edge-1 TERMed and started from a copy of the same binary at another
  # path (the same build: no upgrade between versions is run).
  edge_kill 1 TERM
  install -m 0755 "$KAPKAN" "$W/kapkan-swapped"
  tsw=$EPOCHREALTIME
  edge_start 1 "$W/kapkan-swapped"
  if until_true 20 announcing 1 >/dev/null; then
    ok "edge-1 on the swapped binary answers 200 announce for both ($(sd "$tsw" "$EPOCHREALTIME") s)"
  else
    bad "edge-1 on the swapped binary: /steer not 200 announce within 20 s ($(steer_line))"
  fi
  bfb_end F
}

# ================================================================ ARM H
# The eleven causes. h_cause CASE applies the cause; h_control CASE runs its
# positive control, bounded, and sets H_TPC when it passed (H_TEND: the
# window's end); h_vip CASE is the address check inside the window (H_VIP:
# what it saw); h_oldrule judges the v1.8 rule over the window; h_restore
# CASE undoes the cause and runs the restore's own control.
h_window() { case $1 in origin_bh | brain_kill) echo 20 ;; brain_drop) echo 60 ;; *) echo 15 ;; esac; }
h_etags() { H_ET1=$(sfield 1 accepted_etag); H_ET2=$(sfield 2 accepted_etag); }
h_taken() { # both nodes' accepted_etag moved off H_ET1/H_ET2 within 15 s
  wait_ne 15 "$H_ET1" sfield 1 accepted_etag && wait_ne 15 "$H_ET2" sfield 2 accepted_etag
}
challenge_on() { [ "$(nmetric "$1" "kapkan_edge_challenge_active{zone=\"$ZONE\"}")" = 1 ]; }
challenge_any() { challenge_on 1 || challenge_on 2; }
h_gauges_off() { [ "$(nmetric 1 "kapkan_edge_challenge_active{zone=\"$ZONE\"}")" = 0 ] && [ "$(nmetric 2 "kapkan_edge_challenge_active{zone=\"$ZONE\"}")" = 0 ]; }
h_refused_both() { # both nodes refused the document and kept the generation they had
  local n
  for n in 1 2; do
    [ "$(sfield "$n" converged)" = false ] && [ "$(sfield "$n" test_ok)" = false ] || return 1
  done
  [ "$(sfield 1 generation)" = "$H_GEN1" ] && [ "$(sfield 2 generation)" = "$H_GEN2" ]
}
h_pid_unknown() { # /steer's report says the terminator is unknown on both nodes
  local n
  for n in 1 2; do
    steer_read "$n" "$VIP1"
    [ "$(jt "d['inputs']['report']['terminator']" <<< "$SR_BODY")" = unknown ] || return 1
  done
}
h_no_zones() { # edge-1 keeps both addresses announced, with the no_zones warning
  local a
  for a in "$VIP1" "$VIP2"; do
    steer_read 1 "$a"
    [ "$SR_CODE" = 200 ] && [ "$(jt "d.get('verdict') + ' ' + d.get('warning', '')" <<< "$SR_BODY")" = "announce no_zones" ] || return 1
  done
}
h_uget_rc() { uget "$1" >/dev/null; echo $?; }
h_placed_away() { h_no_zones && [ "$(h_uget_rc 1)" = 35 ]; }
h_alive_both() { [ "$(node_f edge-1 "n['alive']")" = true ] && [ "$(node_f edge-2 "n['alive']")" = true ]; }
h_converged_both() { [ "$(sfield 1 converged)" = true ] && [ "$(sfield 2 converged)" = true ]; }
h_healthy_both() { hcode_is 1 200 && hcode_is 2 200; }
h_cause() {
  local n
  case $1 in
    lever) e2_lever_on e7-H ;;
    flood)
      h_etags
      ZONE_CHALLENGE=auto; zones_yaml; reload_brain
      if h_taken; then ok "both nodes took the zone's automatic challenge (zone_rps 10, hold 30 s)"; else bad "the automatic challenge did not reach both nodes within 15 s"; fi
      H_FLOOD_T0=$EPOCHREALTIME
      ip netns exec cli python3 "$W/flood.py" "$ZONE" 25 /flood "" "$FLOODSRC" > "$W/h-flood.out" 2>&1 &
      FLOOD_PID=$!
      ;;
    origin_stop) e2_origin_off ;;
    origin_bh) ip netns exec origin iptables -I INPUT -p tcp --dport 8081 -j DROP ;;
    brain_kill) kill_brain || bad "the brain still answers after it was killed" ;;
    brain_drop) brain_drop_on || bad "the router refused a rule that drops the nodes' packets to the brain" ;;
    doc_refused)
      H_GEN1=$(sfield 1 generation); H_GEN2=$(sfield 2 generation)
      ZONE_EXTRA=$EXTRA_BROKEN; zones_yaml; reload_brain
      ;;
    pidfile) for n in 1 2; do mv "/tmp/edge$n-nginx.pid" "/tmp/edge$n-nginx.pid.e7"; done ;;
    cert_gone)
      h_etags
      for n in 1 2; do
        rm -rf "$W/certbak-$n"
        cp -a "/var/lib/kapkan-edge$n/certs/$ZONE" "$W/certbak-$n"
        rm -rf "/var/lib/kapkan-edge$n/certs/$ZONE"
      done
      # A change that re-renders: a deleted certificate alone triggers none.
      ZONE_EXTRA=$EXTRA2; zones_yaml; reload_brain
      ;;
    placement) ZONE_HG=pop-b; zones_yaml; reload_brain ;;
    kill_quic) for n in 1 2; do ip netns exec "edge$n" iptables -I INPUT -p udp --dport 443 -j DROP; done ;;
  esac
}
h_control() {
  local c=$1 n t rc good=""
  H_TPC=""
  case $c in
    lever) rung_both && H_TPC=$EPOCHREALTIME ;;
    flood)
      if H_TPC=$(until_true 25 challenge_any); then
        info "the zone-wide challenge is on: edge-1 $(nmetric 1 "kapkan_edge_challenge_active{zone=\"$ZONE\"}"), edge-2 $(nmetric 2 "kapkan_edge_challenge_active{zone=\"$ZONE\"}")"
      fi
      ;;
    origin_stop | origin_bh)
      ip netns exec cli curl -s -o /dev/null -m2 "http://$ORIGIN:8081/" 2>/dev/null; rc=$?
      { [ "$c" = origin_stop ] && [ "$rc" = 7 ]; } || { [ "$c" = origin_bh ] && [ "$rc" = 28 ]; } && H_TPC=$EPOCHREALTIME
      ;;
    brain_kill)
      ip netns exec cli curl -s -o /dev/null -m2 "http://$BRAIN:8080/healthz" 2>/dev/null; rc=$?
      [ "$rc" = 7 ] && H_TPC=$EPOCHREALTIME ;;
    brain_drop)
      ip netns exec edge1 curl -s -o /dev/null -m2 "http://$BRAIN:8080/healthz" 2>/dev/null; rc=$?
      [ "$rc" = 28 ] && H_TPC=$EPOCHREALTIME ;;
    doc_refused) H_TPC=$(until_true 15 h_refused_both) ;;
    pidfile)
      t=$EPOCHREALTIME
      while :; do
        h_healthz_503_both && { good=yes; break; }
        past "$(tadd "$t" 1.5)" && break
        sleep 0.05
      done
      [ -n "$good" ] && until_true 3 h_pid_unknown >/dev/null && H_TPC=$EPOCHREALTIME
      ;;
    cert_gone)
      good=yes
      for n in 1 2; do [ -e "/var/lib/kapkan-edge$n/certs/$ZONE" ] && good=""; done
      h_taken || good=""
      for n in 1 2; do uget_is "$n" "200 edge-$n" || good=""; done
      [ -n "$good" ] && H_TPC=$EPOCHREALTIME
      ;;
    placement) H_TPC=$(until_true 15 h_placed_away) ;;
    kill_quic)
      H3TMO=1
      batch 10 h3 "$W/h-kill_quic-h3off.txt"
      H3TMO=5
      [ "$(ncode 000 "$W/h-kill_quic-h3off.txt")" = 10 ] && H_TPC=$EPOCHREALTIME
      ;;
  esac
  if [ -n "$H_TPC" ]; then
    ok "positive control ($c): $(h_control_text "$c")"
    H_TEND=$(tadd "$H_TPC" "$(h_window "$c")")
    [ "$c" = flood ] && H_TEND=$(tadd "$H_FLOOD_T0" 30)
    return 0
  fi
  bad "precondition: case $c: its positive control did not pass ($(h_control_text "$c")); its window is skipped"
  return 1
}
# h_healthz_503_both — one read of each node's /healthz, both 503.
h_healthz_503_both() { hcode_is 1 503 && hcode_is 2 503; }
h_control_text() {
  case $1 in
    lever) echo "both nodes serve the rung's page" ;;
    flood) echo "kapkan_edge_challenge_active is 1 on at least one node within 25 s of the flood's start" ;;
    origin_stop) echo "the origin refuses on :8081 (curl exit 7)" ;;
    origin_bh) echo "a direct request to the origin times out (curl exit 28)" ;;
    brain_kill) echo "the brain refuses on :8080 (curl exit 7)" ;;
    brain_drop) echo "from edge-1 a request to the brain times out (curl exit 28)" ;;
    doc_refused) echo "both nodes report converged false, test_ok false and the generation they had" ;;
    pidfile) echo "/healthz 503 on both nodes within 1.5 s, and /steer's report says the terminator is unknown" ;;
    cert_gone) echo "the certificate directories are gone, the re-render's trigger reached both nodes, and each still serves 200 from the certificate it holds in memory" ;;
    placement) echo "edge-1 answers 200 announce with the no_zones warning for both addresses and fails TLS for $ZONE (curl exit 35)" ;;
    kill_quic) echo "10 of 10 h3 requests time out" ;;
  esac
}
h_vip() {
  local c=$1 f="$W/h-$1-vip.txt" k x n200s
  case $c in
    lever | flood | origin_stop)
      batch 40 tcp "$f"; H_VIP=$(vmix "$f")
      if answers "$f" 40; then ok "the address answers 40 of 40 with an HTTP status from a node ($H_VIP)"; else bad "through the address: $H_VIP"; fi
      ;;
    origin_bh)
      if tls_done 5 "$f" -m 2; then ok "5 of 5 TLS handshakes through the address complete"; else bad "TLS handshakes through the address: $(awk '$1+0 > 0' "$f" | wc -l | tr -d ' ') of 5"; fi
      H_VIP="tls:$(awk '$1+0 > 0' "$f" | wc -l | tr -d ' ')/5,http:$(awk '{print $2}' "$f" | sort | uniq -c | awk '{printf "%s%s=%s", (NR > 1 ? "/" : ""), $2, $1}')"
      ;;
    brain_drop)
      : > "$f"
      for k in 0 1 2 3; do
        sleep_until "$(tadd "$H_TPC" $((15 * k)))"
        batch 40 tcp "$f.$k"; cat "$f.$k" >> "$f"
        if serves200 "$f.$k" 40; then ok "batch $((k + 1)) of 4: 40 of 40 200s through the address"; else bad "batch $((k + 1)) of 4 through the address: $(vmix "$f.$k")"; fi
      done
      H_VIP=$(vmix "$f")
      ;;
    placement)
      # The honest exception: edge-1 stays announced without the zone, so the
      # requests hashed to it fail TLS; every 200 must still be edge-2's.
      batch 40 tcp "$f"; H_VIP=$(vmix "$f")
      x=$(awk '$1 == "200" && $2 != "edge-2"' "$f" | wc -l | tr -d ' ')
      n200s=$(n200 "$f")
      if [ "$x" = 0 ] && [ "$n200s" -ge 1 ]; then ok "every 200 through the address comes from edge-2 ($H_VIP)"; else bad "through the address with $ZONE placed on edge-2 alone: $H_VIP"; fi
      x=0; for k in $(seq 1 10); do uget_is 2 "200 edge-2" && x=$((x + 1)); done
      if [ "$x" = 10 ]; then ok "edge-2 serves $ZONE: 10 of 10 200s"; else bad "edge-2 serves $ZONE: $x of 10 200s"; fi
      ;;
    *)
      batch 40 tcp "$f"; H_VIP=$(vmix "$f")
      if serves200 "$f" 40; then ok "40 of 40 200s through the address ($H_VIP)"; else bad "through the address: $H_VIP"; fi
      ;;
  esac
}
# h_oldrule CASE T0 T1 — the v1.8 rule over [T0, T1]: asserted where its
# predicate implies a verdict, recorded elsewhere. Sets H_OLD (one token per
# node) and H_OLDV (PASS or FAIL when asserted, REC when not).
h_oldrule() {
  local c=$1 t0=$2 t1=$3 n want x v=PASS asserted=""
  H_OLD=""
  for n in 1 2; do
    case $c in
      lever | origin_stop | origin_bh | pidfile) want=withdraw ;;
      flood) want=""; [[ " $H_FLIPPED " == *" $n "* ]] && want=withdraw ;;
      placement) want=announce; [ "$n" = 1 ] && want=withdraw ;;
      *) want=announce ;;
    esac
    if [ -n "$want" ]; then
      asserted=yes
      if x=$(oldrule_all "$n" "$t0" "$t1" "$want"); then ok "the v1.8 rule ($c): $x"; else bad "the v1.8 rule ($c): $x"; v=FAIL; fi
    fi
    H_OLD="${H_OLD:+$H_OLD,}$(oldrule_token "$n" "$t0" "$t1")"
  done
  [ -n "$asserted" ] || v=REC
  H_OLDV=$v
}
h_restore() {
  local n i
  case $1 in
    lever) e2_lever_off; e2_vip_200 ;;
    flood)
      for i in $(seq 1 25); do alive "$FLOOD_PID" || break; sleep 0.2; done
      alive "$FLOOD_PID" && kill "$FLOOD_PID" 2>/dev/null
      [ -n "$FLOOD_PID" ] && wait "$FLOOD_PID" 2>/dev/null
      FLOOD_PID=""
      info "the flood: $(cat "$W/h-flood.out" 2>/dev/null)"
      ZONE_CHALLENGE=off; zones_yaml; reload_brain
      if until_true 20 h_gauges_off >/dev/null; then
        ok "the challenge is off again on both nodes"
      else
        bad "kapkan_edge_challenge_active after the restore: edge-1 $(nmetric 1 "kapkan_edge_challenge_active{zone=\"$ZONE\"}"), edge-2 $(nmetric 2 "kapkan_edge_challenge_active{zone=\"$ZONE\"}")"
      fi
      ;;
    origin_stop) e2_origin_on ;;
    origin_bh)
      ip netns exec origin iptables -D INPUT -p tcp --dport 8081 -j DROP
      if until_true 5 origin_up >/dev/null; then ok "the origin answers directly again"; else bad "the origin does not answer after the rule was deleted"; fi
      ;;
    brain_kill)
      start_brain
      if until_true 35 h_alive_both >/dev/null; then ok "the brain is back and sees both nodes alive"; else bad "after the brain's restart: alive edge-1 $(node_f edge-1 "n['alive']"), edge-2 $(node_f edge-2 "n['alive']")"; fi
      ;;
    brain_drop)
      brain_drop_off || bad "deleting the router's drop rules"
      if until_true 35 h_alive_both >/dev/null; then ok "the drop lifted: the brain sees both nodes alive"; else bad "after the drop: alive edge-1 $(node_f edge-1 "n['alive']"), edge-2 $(node_f edge-2 "n['alive']")"; fi
      ;;
    doc_refused)
      ZONE_EXTRA=$EXTRA; zones_yaml; reload_brain
      if until_true 30 h_converged_both >/dev/null; then ok "the good document is back and both nodes converge"; else bad "after the refused document: converged edge-1 $(sfield 1 converged), edge-2 $(sfield 2 converged)"; fi
      ;;
    pidfile)
      for n in 1 2; do mv -f "/tmp/edge$n-nginx.pid.e7" "/tmp/edge$n-nginx.pid"; done
      if until_true 5 h_healthy_both >/dev/null; then ok "the pid files are back: /healthz 200 on both nodes"; else bad "after the pid files came back: /healthz $(hcode 1)/$(hcode 2)"; fi
      ;;
    cert_gone)
      for n in 1 2; do
        rm -rf "/var/lib/kapkan-edge$n/certs/$ZONE"
        cp -a "$W/certbak-$n" "/var/lib/kapkan-edge$n/certs/$ZONE"
        rm -rf "$W/certbak-$n"
      done
      h_etags
      ZONE_EXTRA=$EXTRA; zones_yaml; reload_brain
      if h_taken && until_true 30 h_converged_both >/dev/null; then
        ok "the certificates are back, re-rendered, and both nodes converge"
      else
        bad "after the certificates came back: converged edge-1 $(sfield 1 converged), edge-2 $(sfield 2 converged)"
      fi
      ;;
    placement)
      ZONE_HG=""; zones_yaml; reload_brain
      if until_true 20 uget_is 1 "200 edge-1" >/dev/null; then ok "$ZONE is placed on edge-1 again and served there"; else bad "after the placement came back: edge-1 answers '$(uget 1)'"; fi
      ;;
    kill_quic)
      for n in 1 2; do ip netns exec "edge$n" iptables -D INPUT -p udp --dport 443 -j DROP; done
      h3_batch 20 "$W/h-kill_quic-h3.txt" h_kill_quic
      ;;
  esac
}
# h_case CASE — one case of arm H, in this order: the steady state, the
# window opened, the cause, its positive control, the checks inside the
# window, the v1.8 rule over it, the restore and its own control, the window
# closed 5 s later, then the transitions count. Nothing of it, the cause's
# onset and the restore included, falls outside its byte-for-byte window.
# Returns 1 only when the steady state could not be restored.
h_case() {
  local c=$1 a0 b0 a1 b1 n x state=""
  info "case $c"
  if ! assert_s0 15; then
    bad "precondition: case $c: the steady state did not hold before it: $S0_WHY"
    restore_s0 "H ($c)" || return 1
  fi
  bfb_begin "H-$c" "$VIP1" "$VIP2"
  a0=$(nout 1); b0=$(nout 2)
  H_VIP=-; H_OLD=-; H_OLDV=FAIL; H_FLIPPED=""
  h_cause "$c"
  if h_control "$c"; then
    if [ "$c" = flood ]; then
      sleep_until "$(tadd "$H_TPC" 3)"
      for n in 1 2; do challenge_on "$n" && H_FLIPPED="$H_FLIPPED $n"; done
      x=""; for n in $H_FLIPPED; do x="${x:+$x,}edge-$n"; done
      numrec H h_flood_flipped "${x:-none}" text
    fi
    h_vip "$c"
    if [ "$c" = cert_gone ]; then
      # Recorded, not asserted: what kapkan edge makes of a deleted
      # certificate is not the contract under test (no route moves is).
      sleep_until "$(tadd "$H_TPC" 5)"
      for n in 1 2; do
        state="${state:+$state;}edge-$n:converged=$(sfield "$n" converged),test_ok=$(sfield "$n" test_ok),generation=$(sfield "$n" generation),test_error=$(sfield "$n" test_error | tr -s ' ,;' '_' | cut -c1-120)"
      done
      numrec H h_cert_gone_node_state "$state" text
    fi
    sleep_until "$H_TEND"
    h_oldrule "$c" "$(tadd "$H_TPC" 3)" "$H_TEND"
  fi
  num H "h_${c}_oldrule" "$H_OLD" text "$H_OLDV" -
  numrec H "h_${c}_vip" "$H_VIP" text
  h_restore "$c"
  # A withdrawal the restore set off has shown by now (fail_window).
  sleep 5
  if bfb_end "H-$c"; then num H "h_${c}_bfb" PASS text PASS -; else num H "h_${c}_bfb" FAIL text FAIL -; fi
  a1=$(nout 1); b1=$(nout 2)
  if [ -z "$a0" ] || [ -z "$b0" ] || [ -z "$a1" ] || [ -z "$b1" ]; then
    bad "case $c: a node's /metrics did not answer (edge-1 '$a0' → '$a1', edge-2 '$b0' → '$b1'): its transitions cannot be counted"
    num H "h_${c}_transitions" none count FAIL '=0'
  elif [ "$a1" -lt "$a0" ] || [ "$b1" -lt "$b0" ]; then
    bad "case $c: a transitions counter went down (edge-1 $a0 → $a1, edge-2 $b0 → $b1): a counter reset hides what happened"
    num H "h_${c}_transitions" reset count FAIL '=0'
  else
    numchk H "h_${c}_transitions" "$(( (a1 - a0) + (b1 - b0) ))" count '=0' "case $c: withdraw and drain transitions on both nodes, its restore included"
  fi
  fresh_holddown 1 2
}
arm_H() {
  say "ARM H — eleven causes that must not move a route, with the v1.8 rule beside them"
  local c
  for c in lever flood origin_stop origin_bh brain_kill brain_drop doc_refused pidfile cert_gone placement kill_quic; do
    h_case "$c" || return 1
  done
}

# ================================================================ ARM O
arm_O() {
  say "ARM O — the speaker gone: the brain's inventory notices (edge-2)"
  local t_k wpid rc s a t_unread="" ca2="" ca35="" fails=0 first="" x t7 t8 t_cs t_named t_clr t_s rat3="" rat t_stale="" t_d t_ok
  local rule=(-p tcp --dport 8080 -m string --algo bm --string "POST /api/v1/edge/nodes/edge-2/report" -j DROP)
  # 1. The speaker killed; another live reader polls; a drain nobody reads.
  BFB_DRAIN_OK="2/$VIP2"
  bfb_begin O "$VIP1" "$VIP2"
  t_k=$EPOCHREALTIME
  consumer_stop 2 KILL
  # Another live reader polls both addresses once a second, as a consumer
  # would: the witness must not take it for the speaker.
  (
    while :; do
      for a in "$VIP1" "$VIP2"; do ip netns exec edge2 curl -s -m2 -o /dev/null "http://127.0.0.1:9102/steer?vip=$a&consumer=e7mon"; done
      sleep 1
    done
  ) &
  E7MON_PID=$!
  kedge 2 -s drain -vip "$VIP2" -reason e7-O -wait > "$W/o-wait.out" 2>&1 &
  wpid=$!
  if until_true 3 hz_is 2 "len([t for t in d['steering']['targets'] if t['target'] in ('$VIP1', '$VIP2') and any(r.get('consumer') == 'e7mon' and r.get('dry') is False for r in t.get('readers', []))]) == 2" >/dev/null; then
    ok "positive control: /healthz lists the live reader e7mon on both addresses"
  else
    bad "precondition: /healthz does not list e7mon as a live reader of both addresses"
  fi
  while f_lt "$EPOCHREALTIME" "$(tadd "$t_k" 36)"; do
    s=$EPOCHREALTIME
    if [ -n "$E7MON_PID" ] && f_ge "$s" "$(tadd "$t_k" 35)"; then kill "$E7MON_PID" 2>/dev/null; wait "$E7MON_PID" 2>/dev/null; E7MON_PID=""; fi
    inv_get
    [ "$(invx edge-2 "n.get('alive')")" = true ] || { fails=$((fails + 1)); [ -n "$first" ] || first="alive is not true at +$(sd "$t_k" "$s") s"; }
    [ "$(invx edge-2 "(n.get('report', {}).get('steering', {}).get('consumer') or {}).get('name')")" = kapkan-steer-bird ] ||
      { fails=$((fails + 1)); [ -n "$first" ] || first="the report's consumer at +$(sd "$t_k" "$s") s: $(invx edge-2 "n.get('report', {}).get('steering', {}).get('consumer')")"; }
    if [ -z "$t_unread" ] && [ "$(invx edge-2 "set(['$VIP1', '$VIP2']) <= set(n.get('steering', {}).get('unread', []))")" = true ]; then t_unread=$s; fi
    x=$(invx edge-2 "n.get('report', {}).get('steering', {}).get('consumed_at', '')")
    [ -z "$ca2" ] && f_ge "$s" "$(tadd "$t_k" 2)" && ca2=${x:--}
    [ -z "$ca35" ] && f_ge "$s" "$(tadd "$t_k" 35)" && ca35=${x:--}
    sleep_until "$(tadd "$s" 1)"
  done
  if [ -n "$E7MON_PID" ]; then kill "$E7MON_PID" 2>/dev/null; wait "$E7MON_PID" 2>/dev/null; E7MON_PID=""; fi
  numchk O o_unread_after "$(sd "$t_k" "$t_unread")" s '[29,34]' "the speaker killed → the inventory lists both addresses unread (another live reader polling)"
  if [ -n "$ca2" ] && [ "$ca2" != - ] && [ "$ca2" = "$ca35" ]; then ok "the report's consumed_at stayed $ca2: the monitor's reads were not counted"; else bad "the report's consumed_at moved: '$ca2' at +2 s, '$ca35' at +35 s"; fi
  if [ "$fails" = 0 ]; then ok "edge-2 alive throughout, its report's consumer still kapkan-steer-bird"; else bad "the inventory while the speaker was gone: $fails failed sample(s); the first: $first"; fi
  wait "$wpid"; rc=$?
  if [ "$rc" = 1 ] &&
     grep -E "^kapkan edge: kapkan-steer-bird did not read ${VIP2_RE}'s new drain within 30s; it is drain \\(drained\\)" "$W/o-wait.out" | grep -F '; ignored other readers: ' | grep -qF 'e7mon at '; then
    ok "-wait exits 1 after 30 s: kapkan-steer-bird did not read the drain, and it names e7mon as a reader it ignored"
  else
    bad "-s drain -wait with the speaker gone: rc $rc, $(tr '\n' '|' < "$W/o-wait.out")"
  fi
  bfb_end O
  BFB_DRAIN_OK=""
  # 2. The speaker back: its first named read clears unread.
  kedge 2 -s undrain -vip "$VIP2" > "$W/o-undrain.out" 2>&1; rc=$?
  [ "$rc" = 0 ] || bad "-s undrain -vip $VIP2: rc $rc, $(tr '\n' '|' < "$W/o-undrain.out")"
  t_cs=$EPOCHREALTIME
  consumer_start 2 0 || bad "edge-2's consumer did not start again"
  # Its first read of each address is anonymous and does not count.
  t7=$(poll 10 shim_first 2 curl "vip=${VIP1_RE}&consumer=kapkan-steer-bird" "$t_cs")
  t8=$(poll 10 shim_first 2 curl "vip=${VIP2_RE}&consumer=kapkan-steer-bird" "$t_cs")
  if [ -n "$t7" ] && [ -n "$t8" ]; then
    t_named=$(f_max "$t7" "$t8")
    numrec O o_first_named_read "$(sd "$t_cs" "$t_named")" s
    t_clr=$(until_true 10 inv_is edge-2 "n.get('name') == 'edge-2' and not n.get('steering', {}).get('unread')")
    numchk O o_unread_cleared "$(sd "$t_named" "$t_clr")" s '<=5' "the speaker's first named read → unread empty"
  else
    bad "the restarted consumer made no named read of both addresses within 10 s"
    num O o_first_named_read none s FAIL -
    num O o_unread_cleared none s FAIL '<=5'
  fi
  # 3. Stale while polling: the node's reports dropped, its polls not.
  ip netns exec edge2 iptables -I OUTPUT "${rule[@]}"
  t_s=$EPOCHREALTIME; fails=0; first=""
  while f_lt "$EPOCHREALTIME" "$(tadd "$t_s" 75)"; do
    s=$EPOCHREALTIME
    inv_get
    rat=$(invx edge-2 "n.get('reported_at', '')")
    if f_ge "$s" "$(tadd "$t_s" 3)"; then
      if [ -z "$rat3" ]; then rat3=${rat:--}; elif [ "$rat" != "$rat3" ]; then fails=$((fails + 1)); [ -n "$first" ] || first="reported_at moved to '$rat' at +$(sd "$t_s" "$s") s"; fi
    fi
    [ "$(invx edge-2 "n.get('holding') is True or n.get('alive') is True")" = true ] ||
      { fails=$((fails + 1)); [ -n "$first" ] || first="neither holding nor alive at +$(sd "$t_s" "$s") s"; }
    if [ "$(invx edge-2 "n.get('steering', {}).get('stale') is True")" = true ]; then t_stale=$s; break; fi
    sleep_until "$(tadd "$s" 1)"
  done
  numchk O o_stale_after "$(sd "$t_s" "$t_stale")" s '[59,70]' "the reports dropped while the node polls → steering.stale"
  if [ "$fails" = 0 ] && [ -n "$rat3" ] && [ "$rat3" != - ]; then
    ok "reported_at froze at $rat3 while the node kept polling (holding or alive at every sample)"
  else
    bad "while the reports were dropped: $fails failed sample(s); the first: ${first:-no reported_at}"
  fi
  ip netns exec edge2 iptables -D OUTPUT "${rule[@]}"
  t_d=$EPOCHREALTIME
  t_ok=$(until_true 40 inv_is edge-2 "n.get('name') == 'edge-2' and not n.get('steering', {}).get('stale')")
  numchk O o_stale_cleared "$(sd "$t_d" "$t_ok")" s '<=35' "the rule deleted → no longer stale"
}

# ================================================================ ARM P
arm_P() {
  say "ARM P — the brain is a witness, and only a witness"
  local w et1 et2 i1 i2 log0 n a fails=0 first="" sv ss rv rs t0 tw1 tw2 t_w2 t_adv x u1 u2 t_ra t1 t2 t_a1 t_clr
  local ev cnt want det nd blines nb nk s v
  # The advice's WARN record, its msg exactly as internal/api/edge_steer.go
  # logs it.
  local ADVICE_MSG='edge steering advice: most nodes steering an address ask their speakers to take it out for one reason; look for a cause they share (advice only: Kapkan changes nothing)'
  fresh_holddown 1 2
  # The advice settles once every node has reported and 30 s have passed
  # since the brain started: P waits out the rest of 35 s, never fails on it.
  w=$(awk -v t="${BRAIN_T0:-0}" -v n="$EPOCHREALTIME" 'BEGIN {d = 35 - (n - t); printf "%.1f", (d > 0 ? d : 0)}')
  if [ "$w" != 0.0 ]; then info "the brain started less than 35 s ago: waiting $w s for its advice to settle"; snooze "$w"; fi
  numrec P p_brain_wait_s "$w" s
  log0=$(stat -c %s /tmp/brain.log)
  et1=$(etag op edge-1); et2=$(etag op edge-2); i1=$(installs 1); i2=$(installs 2)
  bfb_begin P "$VIP1"
  # 1. What the brain shows requested is what /steer says.
  inv_get
  for n in 1 2; do
    for a in "$VIP1" "$VIP2"; do
      steer_read "$n" "$a"
      sv=$(jt "d.get('verdict', '') + ' ' + d.get('reason', '')" <<< "$SR_BODY")
      ss=$(jt "ep(d.get('since'))" <<< "$SR_BODY")
      rv=$(invx "edge-$n" "[r.get('verdict', '') + ' ' + r.get('reason', '') for r in n.get('steering', {}).get('requested', []) if r.get('address') == '$a'][0]")
      rs=$(invx "edge-$n" "[ep(r.get('since')) for r in n.get('steering', {}).get('requested', []) if r.get('address') == '$a'][0]")
      if [ -z "$sv" ] || [ "$sv" != "$rv" ] || ! f_le "$(absdiff "$ss" "$rs")" 1; then
        fails=$((fails + 1)); [ -n "$first" ] || first="edge-$n $a: /steer '$sv' since $ss, requested '$rv' since $rs"
      fi
    done
  done
  if [ "$fails" = 0 ]; then ok "the inventory's requested verdicts and reasons are /steer's, each since within 1 s"; else bad "requested against /steer: $fails mismatch(es); the first: $first"; fi
  # 2. A common cause: both nodes lose the second address from the kernel.
  t0=$EPOCHREALTIME
  vip_del 1 "$VIP2"; vip_del 2 "$VIP2"
  tw1=$(poll 10 nlog_vc 1 "$VIP2" announce withdraw unbound "$t0")
  tw2=$(poll 10 nlog_vc 2 "$VIP2" announce withdraw unbound "$t0")
  if [ -n "$tw1" ] && [ -n "$tw2" ]; then ok "both nodes withdraw $VIP2 as unbound"; else bad "the unbound withdraw: edge-1 '${tw1:-none}', edge-2 '${tw2:-none}'"; fi
  t_w2=$(f_max "${tw1:-$t0}" "${tw2:-$t0}")
  t_adv=""
  while f_le "$EPOCHREALTIME" "$(tadd "$t_w2" 6)"; do
    inv_get
    if [ "$(jt "[(x.get('address'), x.get('verdict'), x.get('reason'), x.get('nodes'), x.get('carrying')) for x in d.get('steer_advice', [])] == [('$VIP2', 'withdraw', 'unbound', ['edge-1', 'edge-2'], 2)]" <<< "$INV")" = true ]; then
      t_adv=$EPOCHREALTIME; break
    fi
    sleep 0.2
  done
  numchk P p_advice_raise "$(sd "$t_w2" "$t_adv")" s '<=5' "the second withdraw → the brain's one common-cause advice ($VIP2 withdraw unbound, both nodes, carrying 2)"
  v=""; [ -n "$t_adv" ] && v=$(sd "$t_w2" "$(jt "ep(d['steer_advice'][0]['since'])" <<< "$INV")")
  numchk P p_advice_since_lag "$v" s '[0,5]' "the advice's own since, after the second withdraw"
  # The WARN line: waited for, then counted once a second later (a second
  # line would be a second raise).
  poll 5 blog_first "$t0" "$ADVICE_MSG" level=WARN component=api >/dev/null
  sleep 1
  x=$(blog_count "$t0" inf "$ADVICE_MSG" level=WARN component=api addresses="$VIP2" verdict=withdraw reason=unbound nodes=edge-1,edge-2 withdrawn=2 carrying=2)
  if [ "$x" = 1 ]; then ok "the brain logged the advice once, a WARN with every attribute"; else bad "the advice's WARN line: $x match(es)"; fi
  # 3. The address back on both; the advice clears a minute after the first
  # node announces it again (support ends there: a withdrawn address keeps
  # its trigger's reason until it announces).
  u1=$(steer_f 1 "$VIP2" "ep(d['hold_down'].get('until'))"); u2=$(steer_f 2 "$VIP2" "ep(d['hold_down'].get('until'))")
  if f_gt "$u1" 0 && f_gt "$u2" 0; then ok "the loss counts as a flap: a hold-down runs on both nodes"; else bad "no hold-down after the unbound withdraw: until '$u1' / '$u2'"; fi
  sleep_until "$(tadd "$(f_max "${u1:-0}" "${u2:-0}")" 0.5)"
  t_ra=$EPOCHREALTIME
  vip_add 1 "$VIP2"; vip_add 2 "$VIP2"
  t1=$(fib_wait "$VIP2" "has:$E1" "$t_ra" 13); t2=$(fib_wait "$VIP2" "has:$E2" "$t_ra" 13)
  if f_le "$t1" "$(tadd "$t_ra" 13)" && f_le "$t2" "$(tadd "$t_ra" 13)"; then
    ok "both nodes rejoin $VIP2 within 13 s of its return"
  else
    bad "the rejoin of $VIP2: edge-1 '${t1:-none}', edge-2 '${t2:-none}'"
  fi
  t1=$(poll 15 nlog_vc 1 "$VIP2" '*' announce ok "$t_ra"); t2=$(poll 15 nlog_vc 2 "$VIP2" '*' announce ok "$t_ra")
  t_a1=""
  if [ -n "$t1" ] && [ -n "$t2" ]; then t_a1=$(f_min "$t1" "$t2"); else t_a1=$t1$t2; fi
  t_clr=""
  if [ -n "$t_a1" ]; then
    sleep_until "$(tadd "$t_a1" 55)"
    t_clr=$(poll 20 blog_first "$t_a1" 'edge steering advice cleared' level=INFO addresses="$VIP2" verdict=withdraw reason=unbound)
  fi
  numchk P p_advice_clear "$(sd "$t_a1" "$t_clr")" s '[60,66]' "the first node announcing again → the advice cleared"
  if until_true 3 inv_now_is "d.get('nodes_total') == 2 and not d.get('steer_advice')" >/dev/null; then ok "steer_advice is empty again"; else bad "steer_advice after the clear: $(inv_now "d.get('steer_advice')")"; fi
  # 4. The events (with ClickHouse), or the brain saying it keeps none.
  if [ "$P_EVENTS" = 1 ]; then
    sleep 5
    for n in 1 2; do
      ev=$(events steer_changed "edge-$n" "$(tadd "$t0" -1)" "$EPOCHREALTIME")
      cnt=$(jt "len(d['events']) if d.get('available') is True else ''" <<< "$ev")
      want=$(nlog_vc "$n" "$VIP2" '*' '*' '*' "$(tadd "$t0" -1)" "$EPOCHREALTIME")
      det=$(jt "'\n'.join(e.get('detail', '') for e in d.get('events', []))" <<< "$ev")
      x=$(printf '%s\n' "$det" | grep -cvE "^address=$VIP2_RE from=[a-z_]+ to=[a-z_]+ reason=[a-z_]+( since=[^ ]+)?\$")
      # Newest first: the last line is the oldest event.
      if [ -n "$cnt" ] && [ "$cnt" = "$want" ] && [ "$cnt" -ge 2 ] && [ "$x" = 0 ] &&
         [[ "$(printf '%s\n' "$det" | tail -1)" == "address=$VIP2 from=announce to=withdraw reason=unbound"* ]] &&
         [[ "$(printf '%s\n' "$det" | head -1)" == *" to=announce reason=ok"* ]]; then
        ok "edge-$n: $cnt steer_changed events, one per verdict change in its log, the oldest the unbound withdraw, the newest the announce"
      else
        bad "edge-$n's steer_changed events: ${cnt:-unavailable} (its log has $want verdict changes): $(printf '%s' "$det" | tr '\n' '|')"
      fi
    done
    ev=$(events steer_advice "" "$(tadd "$t0" -1)" "$EPOCHREALTIME")
    x=$(jt "sorted([e.get('detail') for e in d.get('events', [])]) == sorted(['raised: address=$VIP2 verdict=withdraw reason=unbound nodes=2/2 edge-1,edge-2', 'cleared: address=$VIP2 verdict=withdraw reason=unbound']) and all(e.get('node', '') == '' for e in d['events'])" <<< "$ev")
    if [ "$x" = true ]; then ok "two steer_advice events, raised and cleared, with no node"; else bad "the steer_advice events: $(jt "[(e.get('node'), e.get('detail')) for e in d.get('events', [])]" <<< "$ev")"; fi
    if [ -n "$C_TKILL" ] && [ -n "$C_TBACK" ]; then
      # Arm C's first nginx death withdrew both addresses on edge-2 at once:
      # one report carrying both changes makes one event, two reports two.
      ev=$(events steer_changed edge-2 "$(tadd "$C_TKILL" -1)" "$C_TBACK")
      det=$(jt "'\n'.join(e.get('detail', '') for e in d.get('events', []) if ' to=withdraw ' in e.get('detail', ''))" <<< "$ev")
      nd=$(printf '%s' "$det" | grep -c .)
      if [ "$nd" = 1 ] && [ "$det" = "addresses=2 from=announce to=withdraw reason=refused: $VIP1,$VIP2" ]; then
        v="grouped"
      elif [ "$nd" = 2 ] && printf '%s\n' "$det" | grep -q "^address=$VIP1_RE from=announce to=withdraw reason=refused" &&
           printf '%s\n' "$det" | grep -q "^address=$VIP2_RE from=announce to=withdraw reason=refused"; then
        v="split"
      else
        v=""
      fi
      if [ -n "$v" ]; then
        ok "arm C's two withdrawals are $v in the events"; numrec P p_c_event_grouping "$v" text
      else
        bad "arm C's withdrawals as events: $(printf '%s' "$det" | tr '\n' '|')"; num P p_c_event_grouping none text FAIL -
      fi
    else
      info "arm C did not run: its withdrawals as events are not checked"
      numrec P p_c_event_grouping skipped text
      NOTES+=("P: arm C's withdrawals as events NOT checked (C did not run)")
    fi
  else
    ev=$(events steer_changed "" "$(tadd "$t0" -1)" "$EPOCHREALTIME")
    if [ "$ev" = '{"available":false,"events":[]}' ]; then ok "without storage the brain says its events are unavailable"; else bad "the events without storage: $ev"; fi
    numrec P p_c_event_grouping skipped text
    NOTES+=("P: events NOT checked (P_EVENTS=0)")
  fi
  # 5. Nothing moved: no document, no install, no ban; the addresses only in
  # the advice lines; the brain's own speaker runs.
  if [ -n "$et1" ] && [ "$(etag op edge-1)" = "$et1" ] && [ "$(etag op edge-2)" = "$et2" ]; then ok "both nodes' documents are unchanged"; else bad "a document changed: edge-1 $et1 → $(etag op edge-1), edge-2 $et2 → $(etag op edge-2)"; fi
  if [ "$(installs 1)" = "$i1" ] && [ "$(installs 2)" = "$i2" ] && [ "$i1" -ge 1 ] && [ "$i2" -ge 1 ]; then ok "no configuration installed on either node ($i1/$i2 before and after)"; else bad "installs: edge-1 $i1 → $(installs 1), edge-2 $i2 → $(installs 2)"; fi
  x=$(api op "$B/bans")
  if [ -n "$x" ] && python3 -c 'import json, sys; d = json.load(sys.stdin); sys.exit(0 if isinstance(d, dict) and isinstance(d.get("bans"), list) else 1)' <<< "$x" 2>/dev/null && ! grep -qE '198\.51\.100\.[78]([^0-9]|$)' <<< "$x"; then
    ok "the brain banned neither address (its ban list names neither)"
  else
    bad "the bans: $x"
  fi
  blines=$(tail -c +$((log0 + 1)) /tmp/brain.log | grep -E '198\.51\.100\.[78]([^0-9]|$)')
  nb=$(printf '%s' "$blines" | grep -vc 'edge steering advice')
  if [ "$nb" = 0 ] && grep -qF 'msg="edge steering advice: most nodes' <<< "$blines"; then
    ok "in P's window the brain logged the addresses only in its advice lines (and the scan finds the advice)"
  else
    bad "brain log lines naming the addresses outside the advice: $nb; the first: $(printf '%s\n' "$blines" | grep -v 'edge steering advice' | head -1)"
  fi
  x=$(blog_count 0 inf 'bgp peer state')
  if [ "${x:-0}" -ge 1 ] 2>/dev/null; then ok "the brain's own BGP speaker runs ($x 'bgp peer state' lines)"; else bad "no 'bgp peer state' line in the brain's log ($x)"; fi
  # 6. No BGP from kapkan edge: every :179 socket in a node is bird's.
  for n in 1 2; do
    s=$(ip netns exec "edge$n" ss -Htanp '( sport = :179 or dport = :179 )')
    cnt=$(printf '%s' "$s" | grep -c .)
    nb=$(printf '%s' "$s" | grep -vc '"bird"')
    nk=$(printf '%s' "$s" | grep -c '"kapkan"')
    if [ "$cnt" -ge 1 ] && [ "$nb" = 0 ] && [ "$nk" = 0 ]; then ok "edge-$n: $cnt BGP socket(s), every one bird's"; else bad "edge-$n's :179 sockets: $(printf '%s' "$s" | tr '\n' '|')"; fi
  done
  bfb_end P
}

# ================================================================ ARM Q
# pcap_count FILE — the packets in a capture; nothing (rc 1) when it cannot
# be read, so a capture that never ran never reads as zero.
pcap_count() { local out; out=$(tcpdump -nn -r "$1" 2>/dev/null) || return 1; printf '%s' "$out" | grep -c .; return 0; }
arm_Q() {
  say "ARM Q — idle hygiene: twenty seconds of probes complete no handshake and write nothing above info"
  local n a t0 t1 i p f16 f15 d7 d8 al lr x
  local -A e0=() e1=() lr0=() lr1=() ok0=() ok1=()
  # The v1.8 watch requests the zone through each node's :443: paused, and
  # its checks in flight given time to end.
  touch "$W/oldrule.pause"; sleep 3
  # Debian's tcpdump drops to its own user before it opens the file it
  # writes, and $W is root's: -Z root keeps it able to write there.
  for n in 1 2; do
    ip netns exec "edge$n" tcpdump -Z root -i lo -nn -U -w "$W/q-$n-16.pcap" 'tcp src port 443 and tcp[((tcp[12:1] & 0xf0) >> 2):1] = 0x16' 2>>"$W/q-tcpdump.err" &
    TD_PIDS="$TD_PIDS $!"
    ip netns exec "edge$n" tcpdump -Z root -i lo -nn -U -w "$W/q-$n-15.pcap" 'tcp src port 443 and tcp[((tcp[12:1] & 0xf0) >> 2):1] = 0x15' 2>>"$W/q-tcpdump.err" &
    TD_PIDS="$TD_PIDS $!"
  done
  sleep 1.5
  t0=$EPOCHREALTIME
  for n in 1 2; do
    e0[$n]=$(stat -c %s "/tmp/edge$n-nginx-error.log")
    lr0[$n]=$(nmetric "$n" 'kapkan_edge_log_records_total{')
    for a in "$VIP1" "$VIP2"; do ok0[$n$a]=$(nmetric "$n" "kapkan_edge_steer_probe_total{result=\"ok\",vip=\"$a\"}"); done
  done
  snooze 20
  t1=$EPOCHREALTIME
  for n in 1 2; do
    e1[$n]=$(stat -c %s "/tmp/edge$n-nginx-error.log")
    lr1[$n]=$(nmetric "$n" 'kapkan_edge_log_records_total{')
    for a in "$VIP1" "$VIP2"; do ok1[$n$a]=$(nmetric "$n" "kapkan_edge_steer_probe_total{result=\"ok\",vip=\"$a\"}"); done
  done
  # shellcheck disable=SC2086 # one pid per word
  kill -INT $TD_PIDS 2>/dev/null
  for p in $TD_PIDS; do wait "$p" 2>/dev/null; done
  TD_PIDS=""
  numrec Q q_window_s "$(sd "$t0" "$t1")" s
  for n in 1 2; do
    f16=$(pcap_count "$W/q-$n-16.pcap")
    f15=$(pcap_count "$W/q-$n-15.pcap")
    d7=$(delta "${ok0[$n$VIP1]:-}" "${ok1[$n$VIP1]:-}"); d8=$(delta "${ok0[$n$VIP2]:-}" "${ok1[$n$VIP2]:-}")
    numchk Q "q_server_hello_e$n" "$f16" count '=0' "edge-$n: TLS handshake records from :443 in 20 idle seconds"
    numrec Q "q_alerts_e$n" "$f15" count
    if [ "$d7" != none ] && [ "$d8" != none ] && f_ge "$f15" "$((d7 + d8))"; then
      ok "edge-$n: $f15 TLS alerts seen for $((d7 + d8)) ok probes (the capture saw the probes' answers)"
    else
      bad "edge-$n: ${f15:-no} TLS alert(s) for $d7 + $d8 ok probes: the capture missed them"
    fi
    numchk Q "q_log_records_delta_e$n" "$(delta "${lr0[$n]:-}" "${lr1[$n]:-}")" count '=0' "edge-$n: access records written in 20 idle seconds"
    numchk Q "q_probes_ok_e${n}_vip7" "$d7" count '>=18' "edge-$n: ok probes of $VIP1 in 20 s"
    numchk Q "q_probes_ok_e${n}_vip8" "$d8" count '>=18' "edge-$n: ok probes of $VIP2 in 20 s"
    tail -c +$(( ${e0[$n]:-0} + 1 )) "/tmp/edge$n-nginx-error.log" | head -c $(( ${e1[$n]:-0} - ${e0[$n]:-0} )) > "$W/q-$n-errlog.txt"
    al=$(grep -cE '\[(notice|warn|error|crit|alert|emerg)\]' "$W/q-$n-errlog.txt")
    numchk Q "q_errlog_above_info_e$n" "$al" count '=0' "edge-$n: nginx error-log lines above info in 20 idle seconds"
    # Its positive control: each ok probe leaves one info line in that very
    # slice, so a slice that missed them (another file, another span) fails.
    ni=$(grep -cF 'handshake rejected while SSL handshaking' "$W/q-$n-errlog.txt")
    if [ "$d7" != none ] && [ "$d8" != none ] && f_ge "$ni" "$((d7 + d8))"; then
      ok "edge-$n: the error log's slice holds $ni 'handshake rejected' info lines for $((d7 + d8)) ok probes (the check above read where the probes write)"
    else
      bad "edge-$n: the error log's slice holds ${ni:-no} 'handshake rejected' info line(s) for $d7 + $d8 ok probes: the check above read the wrong file or span"
    fi
    x=$(grep -F '[info]' "$W/q-$n-errlog.txt" | sed -E 's/^[^[]*\[info\] [0-9]+#[0-9]+: (\*[0-9]+ )?//; s/, client: .*$//' | sort | uniq -c | awk '{c = $1; $1 = ""; sub(/^ /, ""); printf "%s%s:%d", (NR > 1 ? ";" : ""), $0, c}')
    numrec Q "q_errlog_info_lines_e$n" "${x:-none}" text
  done
  # The positive control: five real handshakes per node are counted.
  for n in 1 2; do
    ip netns exec "edge$n" tcpdump -Z root -i lo -nn -U -w "$W/q-$n-16-control.pcap" 'tcp src port 443 and tcp[((tcp[12:1] & 0xf0) >> 2):1] = 0x16' 2>>"$W/q-tcpdump.err" &
    TD_PIDS="$TD_PIDS $!"
  done
  sleep 1.5
  for n in 1 2; do lr0[$n]=$(nmetric "$n" 'kapkan_edge_log_records_total{'); done
  for n in 1 2; do
    for i in 1 2 3 4 5; do
      ip netns exec "edge$n" curl -s -o /dev/null -m5 --cacert /tmp/pebble-root.crt --resolve "$ZONE:443:127.0.0.1" "https://$ZONE/q$i"
    done
  done
  for i in $(seq 1 25); do
    [ "$(delta "${lr0[1]:-}" "$(nmetric 1 'kapkan_edge_log_records_total{')")" -ge 5 ] 2>/dev/null &&
      [ "$(delta "${lr0[2]:-}" "$(nmetric 2 'kapkan_edge_log_records_total{')")" -ge 5 ] 2>/dev/null && break
    sleep 0.2
  done
  sleep 0.5
  # shellcheck disable=SC2086 # one pid per word
  kill -INT $TD_PIDS 2>/dev/null
  for p in $TD_PIDS; do wait "$p" 2>/dev/null; done
  TD_PIDS=""
  for n in 1 2; do
    f16=$(pcap_count "$W/q-$n-16-control.pcap")
    lr=$(delta "${lr0[$n]:-}" "$(nmetric "$n" 'kapkan_edge_log_records_total{')")
    if f_ge "$f16" 5 && f_ge "$lr" 5; then
      ok "positive control, edge-$n: 5 real requests show $f16 handshake records and $lr access records"
    else
      bad "positive control, edge-$n: 5 real requests showed ${f16:-no readable capture} handshake record(s) and $lr access record(s)"
    fi
  done
  rm -f "$W/oldrule.pause"
}

# ================================================================ main
# The knobs, the entry gates, the log, the traps and the watchdog, setup, the
# arms in their fixed order, the summary (numbers.txt) and the exit code.

ORDER="A J K C D E I G F N M L O Q P H R"   # the arms after B, always in this order

# tee_close — the log's pipe closed (the rig's own end of it is the last)
# and tee given five seconds to write out what is left, so no line is lost
# when the container stops with the rig.
tee_close() {
  [ -n "$TEE_PID" ] || return 0
  exec 1>&3 2>&4
  for _ in $(seq 1 50); do alive "$TEE_PID" || break; sleep 0.1; done
  alive "$TEE_PID" && kill -9 "$TEE_PID" 2>/dev/null
  wait "$TEE_PID" 2>/dev/null
  TEE_PID=""
  return 0
}
# gate_fail TEXT — an entry gate failed: one line naming what is missing, exit
# 2, nothing built.
gate_fail() { echo "$1"; tee_close; exit 2; }
# budget PHASE — the phase's expected seconds on a host at load 3 to 7; the
# watchdog's default cap is twice the sum over the phases a run selects.
budget() {
  case $1 in
    setup) echo 35 ;; B) echo 190 ;; A | J) echo 70 ;; K) echo 30 ;; C | I | G) echo 45 ;;
    D) echo 25 ;; E) echo 150 ;; F) echo 90 ;; N) echo 50 ;; M | Q) echo 35 ;; L) echo 60 ;;
    O) echo 135 ;; P) echo 100 ;; H) echo 480 ;; R) echo 320 ;; *) echo 0 ;;
  esac
}
# kill_tree PID — the process and its own children (a loop's sleep or curl
# would otherwise outlive it, holding the log's pipe open).
kill_tree() { [ -n "${1:-}" ] || return 0; pkill -P "$1" 2>/dev/null; kill "$1" 2>/dev/null; wait "$1" 2>/dev/null; return 0; }
# watchdog_start — the whole run's cap. Bash runs a trapped TERM only once the
# foreground command returns, so the watchdog first TERMs every child of the
# rig but itself (which ends whatever the rig is blocked in at once), then the
# rig; the rig's long waits are snoozes, which the TERM cuts short. A sleep
# cut short is kill_watchdog standing it down at the run's end: the watchdog
# then leaves without a word, so it fires only at its cap.
watchdog_start() {
  (
    exec 2>/dev/null
    sleep "$WATCHDOG_S" || exit 0
    : > "$W/watchdog.fired"
    echo "watchdog: the run exceeded ${WATCHDOG_S}s"
    for p in $(pgrep -P $$); do [ "$p" = "$BASHPID" ] || kill -TERM "$p" 2>/dev/null; done
    kill -TERM $$
  ) &
  WD_PID=$!
}
kill_watchdog() { kill_tree "$WD_PID"; WD_PID=""; }
# host_load_max — the largest load1 the host reported over the run, from
# /lab/host-load.txt when a wrapper outside the container writes it; "-"
# without one.
host_load_max() {
  [ -r /lab/host-load.txt ] || { echo -; return 0; }
  tr -d ',' < /lab/host-load.txt | awk -v t0="${RUN_T0%.*}" '
    $1 + 0 >= t0 - 15 && NF >= 2 { if (!n++ || $2 + 0 > m) m = $2 + 0 }
    END { if (n) print m; else print "-" }'
}
# ch_has_db — ClickHouse lists the database the brain creates at its start.
ch_has_db() { chq 'SHOW DATABASES' | grep -qx kapkan; }

# write_summary [WHY] — numbers.txt (also printed): the header, a `!!` line
# for each way the run fell short, every number (those of an arm that failed
# turned into FAIL: they are not results), every arm's verdict, the totals.
# WHY: the run did not finish, and why.
write_summary() {
  local why=${1:-} end x failed=""
  SUMMARY_DONE=1
  end=$EPOCHREALTIME
  for x in setup B $ORDER; do [ "${ARM_F[$x]:-0}" -gt 0 ] && failed="$failed $x"; done
  {
    echo "# edge-e7-steer.sh — E7.5 steering acceptance"
    printf '# run_start=%s run_end=%s elapsed_s=%s\n' "$(date -u -d "@${RUN_T0%.*}" +%FT%TZ)" \
      "$(date -u -d "@${end%.*}" +%FT%TZ)" "$(awk -v a="$RUN_T0" -v b="$end" 'BEGIN { printf "%.0f", b - a }')"
    printf '# kapkan="%s" bird=%s nginx=%s exabgp=%s clickhouse=%s kernel=%s\n' \
      "$VERS_KAPKAN" "$VERS_BIRD" "$VERS_NGINX" "$VERS_EXABGP" "$VERS_CH" "$(uname -r)"
    printf '# arms=setup %s partial=%s p_events=%s\n' "$SEL" "$PARTIAL" "$P_EVENTS"
    printf '# load_start="%s" load_end="%s" host_load_max=%s\n' "$LOAD_START" \
      "$(cut -d' ' -f1-3 /proc/loadavg 2>/dev/null)" "$(host_load_max)"
    for x in ${NOTES[@]+"${NOTES[@]}"}; do echo "# $x"; done
    if [ -n "$why" ]; then echo "!! THE RUN DID NOT FINISH: $why"; fi
    if [ -n "$STOP_WHY" ]; then echo "!! $STOP_WHY"; fi
    if [ "$FAIL" -gt 0 ]; then echo "!! THIS RUN FAILED: $FAIL of $((PASS + FAIL)) checks failed; quote nothing from an arm marked FAILED"; fi
    awk -v failed=" $failed " '{
      split($1, a, "=")
      if (index(failed, " " a[2] " ")) sub(/ verdict=[A-Z]+ /, " verdict=FAIL ")
      print
    }' "$W/numbers.lines" 2>/dev/null
    arm_verdict setup
    for x in B $ORDER; do arm_verdict "$x"; done
    echo "== E7.5 steering acceptance: $PASS passed, $FAIL failed =="
  } > "$LOGS/numbers.txt"
  echo
  cat "$LOGS/numbers.txt"
}

# copy_logs — what a run leaves in $LOGS beside numbers.txt and rig.txt:
# every daemon log, the final yaml and conf files, the working directory
# (stamped consumer logs, shim logs, the FIB monitor's log, the v1.8 watch's
# logs, the byte-for-byte snapshots, arm Q's captures, bird's configurations)
# and both nodes' live renders.
copy_logs() {
  local n d
  cp -f /tmp/*.log /tmp/*.out /tmp/*.yaml /tmp/*.conf /tmp/*.json /tmp/ch.xml /tmp/e2-back.txt "$LOGS/" 2>/dev/null
  rm -f "$W/kapkan-swapped"
  cp -a "$W/." "$LOGS/" 2>/dev/null
  for n in 1 2; do
    d="$LOGS/render-edge$n"; mkdir -p "$d"
    cp -f "/var/lib/kapkan-edge$n/conf/live/"*.conf "$d/" 2>/dev/null
  done
}

# cleanup [init] — on every exit (the EXIT trap): the summary when the run
# did not write one, every process the rig started, the namespaces, the
# bridge and the /etc/hosts lines it added, then the logs copied out. `init`
# (once, before setup) removes what an earlier run in this container left and
# writes nothing. Processes are stopped by recorded pid or by netns
# membership; a pattern is anchored and never a word of the rig's own
# command line.
cleanup() {
  local rc=$? mode=${1:-exit} n p ns why="" fired=0
  if [ "$mode" = exit ]; then
    trap '' INT TERM
    # The watchdog's mark is read before it is stood down, so the reason
    # below can only come from a watchdog that fired.
    [ -e "$W/watchdog.fired" ] && fired=1
    kill_watchdog
    if [ "$SUMMARY_DONE" != 1 ]; then
      if [ "$fired" = 1 ]; then
        why="the watchdog stopped it at its cap of ${WATCHDOG_S} s"
      elif [ "$rc" = 130 ]; then
        why="it was interrupted (INT or TERM)"
      else
        why="the rig exited with status $rc"
      fi
      if [ "$CUR_ARM" = setup ]; then why="$why, in setup"; else why="$why, in arm $CUR_ARM"; fi
      bad "the run did not finish: $why"
      write_summary "$why"
    fi
  fi
  for n in 1 2; do kill_tree "${OLDRULE_PID[$n]:-}"; OLDRULE_PID[$n]=""; done
  # shellcheck disable=SC2086 # one pid per word
  [ -n "$TD_PIDS" ] && kill -INT $TD_PIDS 2>/dev/null
  TD_PIDS=""
  for p in "$HOLD_PID" "$FLOOD_PID" "$MON_PID"; do [ -n "$p" ] && kill "$p" 2>/dev/null; done
  HOLD_PID=""; FLOOD_PID=""; MON_PID=""
  kill_tree "$E7MON_PID"; E7MON_PID=""
  exa_stop
  for n in 1 2; do consumer_stop "$n" KILL; done
  for n in 1 2; do edge_kill "$n" KILL; done
  for n in 1 2; do nginx_kill "$n"; done
  for ns in rtr edge1 edge2; do bird_stop "$ns"; done
  p=$(cat /tmp/brain.pid 2>/dev/null)
  [ -n "$p" ] && kill "$p" 2>/dev/null
  stop_ch
  pkill -f "^$PEBBLE " 2>/dev/null
  pkill -f "^python3 $W/origin\\.py" 2>/dev/null
  for ns in rtr edge1 edge2 brain origin ca cli e7gate; do
    ip netns pids "$ns" 2>/dev/null | xargs -r kill -9 2>/dev/null
    ip netns del "$ns" 2>/dev/null
  done
  ip link del brsvc 2>/dev/null
  for p in ${HOSTS_ADDED[@]+"${HOSTS_ADDED[@]}"}; do hosts_drop_line "$p"; done
  HOSTS_ADDED=()
  hosts_drop "$ZONE"; hosts_drop "$ZONEB"
  if [ "$mode" = init ]; then
    # What an earlier run in this container left: its logs would mix with
    # this run's (some checks count a log's lines from its start), and the
    # brain would load its state file.
    rm -rf "$W" /tmp/ch
    rm -f /tmp/brain.log /tmp/brain.pid /tmp/edge-state.json /tmp/edge1.log /tmp/edge2.log \
      /tmp/edge1-nginx.log /tmp/edge2-nginx.log /tmp/edge1-nginx-error.log /tmp/edge2-nginx-error.log \
      /tmp/edge1-nginx.pid /tmp/edge2-nginx.pid /tmp/edge1-nginx.pid.e7 /tmp/edge2-nginx.pid.e7 \
      /tmp/pebble.log /tmp/clickhouse.log /tmp/origin.log /tmp/bird-rtr.log /tmp/bird-edge1.log \
      /tmp/bird-edge2.log /tmp/check.out /tmp/e2-back.txt
    return 0
  fi
  copy_logs
  echo "the logs and numbers.txt are in $LOGS"
  tee_close
  # A run that did not finish failed, whatever stopped it: its exit code is
  # a failed check's.
  [ -z "$why" ] || exit 1
  return 0
}

# rig_setup — the topology, bird on the router and both nodes, the FIB
# monitor, the services (ClickHouse when P checks events, the brain, the
# origin, Pebble), both nodes' nginx with nothing to serve yet, and both
# consumers, which hold until kapkan edge answers. kapkan edge itself starts
# in arm B: both nodes are born new.
rig_setup() {
  local n x t=$EPOCHREALTIME
  say "SETUP — the topology, bird, the services, both nodes' nginx and consumers"
  net_up
  mon_start
  birds_up
  extra_files; zones_yaml
  if [ "$CH_ON" = 1 ]; then
    ch_conf; start_ch
    if wait_ch; then
      ok "ClickHouse answers beside the brain ($VERS_CH)"
    else
      bad "ClickHouse did not start (see /tmp/clickhouse.log): $(tail -3 /tmp/clickhouse.log 2>/dev/null | tr '\n' ' ')"
    fi
  fi
  brain_yaml
  x=$(check_config)
  if [ "$x" = 0 ]; then ok "the brain's configuration passes -check-config"; else bad "-check-config on /tmp/brain.yaml: exit $x, $(tr '\n' ' ' < /tmp/check.out)"; fi
  start_brain
  if brain_up; then ok "the brain answers on $BRAIN:8080"; else bad "the brain does not answer (see /tmp/brain.log): $(tail -3 /tmp/brain.log 2>/dev/null | tr '\n' ' ')"; fi
  if [ "$CH_ON" = 1 ]; then
    if until_true 10 ch_has_db >/dev/null; then
      ok "the brain created its database in ClickHouse: its events are stored"
    else
      bad "ClickHouse lists no kapkan database 10 s after the brain's start: $(chq 'SHOW DATABASES' | tr '\n' ' ')"
    fi
  fi
  origin_write; flood_write
  if origin_start; then ok "the origin answers on $ORIGIN:8081"; else bad "the origin does not answer on $ORIGIN:8081"; fi
  pebble_start
  rm -rf "$STATE1" "$STATE2" "$SOCKS1" "$SOCKS2"
  mkdir -p "$SOCKS1" "$SOCKS2"
  for n in 1 2; do nginx_conf "$n"; nginx_start "$n"; done
  for n in 1 2; do
    # Arm D kills the master alone and reaps it by this pid.
    if wait_nginx "$n" && [ -n "${NGINX_PID[$n]}" ] && [ "${NGINX_PID[$n]}" = "$(cat "/tmp/edge$n-nginx.pid" 2>/dev/null)" ]; then
      ok "nginx runs in edge$n's netns, and the pid the rig recorded is the master's (its pid file's)"
    else
      bad "nginx in edge$n: recorded pid '${NGINX_PID[$n]}', pid file '$(cat "/tmp/edge$n-nginx.pid" 2>/dev/null)' (see /tmp/edge$n-nginx.log)"
    fi
  done
  for n in 1 2; do edge_yaml "$n" s0; done
  consumers_up
  numrec setup setup_s "$(sd "$t" "$EPOCHREALTIME")" s
}

# run_arm X — arm X in this shell (it starts daemons and sets what later arms
# read), its duration recorded.
run_arm() {
  local x=$1 t=$EPOCHREALTIME rc
  ARM_RAN[$x]=1
  "arm_$x"; rc=$?
  ARM_SECS[$x]=$(sd "$t" "$EPOCHREALTIME")
  numrec "$x" "${x,,}_arm_s" "${ARM_SECS[$x]}" s
  BFB_DRAIN_OK=""
  return "$rc"
}

# ---------------------------------------------------------------- the knobs
SEL="B"
if [ "$ARMS" = all ]; then
  SEL="B $ORDER"
else
  want=" $(tr ',' ' ' <<< "${ARMS^^}" | tr -s ' ') "
  for x in $want; do
    case " B $ORDER " in
      *" $x "*) ;;
      *) gate_fail "ARMS=\"$ARMS\": '$x' is not an arm (the arms are B $ORDER; B always runs)" ;;
    esac
  done
  for x in $ORDER; do [[ "$want" == *" $x "* ]] && SEL="$SEL $x"; done
fi
case $P_EVENTS in 0 | 1) ;; *) gate_fail "P_EVENTS=$P_EVENTS: 1 (events checked, with ClickHouse) or 0 (without)" ;; esac
PARTIAL=no
{ [ "$SEL" = "B $ORDER" ] && [ "$P_EVENTS" = 1 ]; } || PARTIAL=yes
[[ " $SEL " == *" P "* ]] && [ "$P_EVENTS" = 1 ] && CH_ON=1
if [ -z "$WATCHDOG_S" ]; then
  WATCHDOG_S=$(budget setup)
  for x in $SEL; do WATCHDOG_S=$((WATCHDOG_S + $(budget "$x"))); done
  WATCHDOG_S=$((2 * WATCHDOG_S))
fi
[[ "$WATCHDOG_S" =~ ^[1-9][0-9]*$ ]] || gate_fail "WATCHDOG_S=$WATCHDOG_S: a whole number of seconds"

# ---------------------------------------------------------------- the gates
[ -f /.dockerenv ] || gate_fail "this rig builds netns, bridges and routes: run it inside the privileged container from the header, not on your host"
# The log: everything the rig prints also lands in rig.txt. A numbers.txt
# from an earlier run goes first, so no run is ever read off another's.
[ -d /lab ] && LOGS=/lab/logs
mkdir -p "$LOGS" || gate_fail "cannot create $LOGS"
rm -f "$LOGS/numbers.txt"
: > "$LOGS/rig.txt"
exec 3>&1 4>&2
# tee ignores INT and TERM, so it outlives the watchdog's sweep and writes the
# summary the trap prints.
exec > >(trap '' INT TERM; exec tee -a "$LOGS/rig.txt") 2>&1
TEE_PID=$!
echo "edge-e7-steer.sh: arms setup $SEL; P_EVENTS=$P_EVENTS; the watchdog's cap ${WATCHDOG_S} s; logs in $LOGS"
for x in unshare iptables ip ss tcpdump python3 bird birdc nginx curl openssl pgrep pkill; do
  command -v "$x" >/dev/null || gate_fail "$x is required: install the packages the header lists"
done
[ -x "$KAPKAN" ] || gate_fail "kapkan binary not found at $KAPKAN"
[ -x "$PEBBLE" ] || gate_fail "pebble binary not found at $PEBBLE"
[ -r "$STEER_BIRD" ] || gate_fail "the consumer is not readable at $STEER_BIRD (STEER_BIRD; the rig runs the checkout's engine/deploy/kapkan-steer-bird)"
[ -e /proc/sys/net/ipv4/fib_multipath_hash_policy ] || gate_fail "this kernel has no net.ipv4.fib_multipath_hash_policy: it cannot hash over two nodes, and two nodes behind one address are the point of this rig"
grep -q -- --with-http_v3_module <<< "$(nginx -V 2>&1)" || gate_fail "this nginx has no http_v3_module: $(nginx -v 2>&1)"
grep -q HTTP3 <<< "$(curl -V 2>&1)" || gate_fail "this curl has no HTTP3: $(curl -V 2>&1 | head -1)"
VERS_BIRD=$(bird --version 2>&1 | grep -oE '[0-9]+\.[0-9]+(\.[0-9]+)?' | head -1)
case ${VERS_BIRD:-} in
  2.*) ;;
  *) gate_fail "bird ${VERS_BIRD:-of no known version} ($(bird --version 2>&1 | head -1)): the rig's configurations are bird 2's" ;;
esac
[ "$VERS_BIRD" = 2.17.6 ] || echo "  WARN  bird $VERS_BIRD: the rig's bounds were measured on bird 2.17.6"
# Arm O drops one node's reports by their request line while its polls pass:
# that needs iptables' string match.
ip netns del e7gate 2>/dev/null
if ip netns add e7gate 2>/dev/null; then
  x=$(ip netns exec e7gate iptables -A OUTPUT -p tcp --dport 8080 -m string --algo bm --string x -j DROP 2>&1); rc=$?
  ip netns del e7gate
else
  x="ip netns add e7gate failed"; rc=1
fi
[ "$rc" = 0 ] || gate_fail "arm O's stale-while-polling needs xt_string (iptables -m string): $x"
if [ "$CH_ON" = 1 ]; then
  [ -x "$CLICKHOUSE" ] || gate_fail "clickhouse binary not found at $CLICKHOUSE (arm P checks the brain's events; P_EVENTS=0 runs it without)"
fi
if [[ " $SEL " == *" R "* ]]; then
  command -v exabgp >/dev/null || gate_fail "arm R needs exabgp (Debian's exabgp package)"
  command -v runuser >/dev/null || gate_fail "arm R needs runuser (util-linux)"
  [ -r /etc/exabgp/exabgp.env ] || gate_fail "arm R needs /etc/exabgp/exabgp.env (Debian's exabgp package installs it)"
  id exabgp >/dev/null 2>&1 || gate_fail "arm R needs the exabgp user (Debian's exabgp package creates it)"
fi
VERS_KAPKAN=$("$KAPKAN" -version 2>&1 | head -1)
VERS_NGINX=$(nginx -v 2>&1 | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1)
command -v exabgp >/dev/null && VERS_EXABGP=$(exabgp --version 2>&1 | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1)
[ -x "$CLICKHOUSE" ] && VERS_CH=$("$CLICKHOUSE" --version 2>/dev/null | grep -oE '[0-9]+\.[0-9]+\.[0-9.]+' | head -1)
VERS_KAPKAN=${VERS_KAPKAN:--}; VERS_NGINX=${VERS_NGINX:--}; VERS_EXABGP=${VERS_EXABGP:--}; VERS_CH=${VERS_CH:--}
echo "$VERS_KAPKAN; bird $VERS_BIRD; nginx $VERS_NGINX; exabgp $VERS_EXABGP; clickhouse $VERS_CH; kernel $(uname -r)"

# ---------------------------------------------------------------- the run
trap cleanup EXIT
trap 'exit 130' INT TERM
cleanup init
mkdir -p "$W"
watchdog_start

rig_setup
if [ "${ARM_F[setup]:-0}" -gt 0 ]; then
  STOPPED=setup; STOP_WHY="NO ARM RAN: setup failed (its FAIL lines are above)"
else
  if ! run_arm B; then
    STOPPED=B; STOP_WHY="THE ARMS AFTER B DID NOT RUN: the steady state did not hold after the bootstrap"
  fi
fi
if [ -z "$STOPPED" ]; then
  last=${SEL##* }
  for x in $SEL; do
    [ "$x" = B ] && continue
    run_arm "$x"
    # An arm that restores the steady state itself (H, between its cases)
    # stops the run as main would.
    if [ -n "$STOPPED" ]; then
      STOP_WHY="THE ARMS AFTER $x DID NOT RUN: the steady state could not be restored (after $STOPPED)"
      break
    fi
    # R is last and never restored; nothing runs after the last arm.
    if [ "$x" = R ] || [ "$x" = "$last" ]; then break; fi
    if ! assert_s0 5 && ! restore_s0 "$x"; then
      STOP_WHY="THE ARMS AFTER $x DID NOT RUN: the steady state could not be restored"
      break
    fi
  done
fi
kill_watchdog
write_summary
if [ "$FAIL" -gt 0 ]; then exit 1; fi
if [ "$PARTIAL" = yes ]; then exit 3; fi
exit 0
