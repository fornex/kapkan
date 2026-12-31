# network-integration lab

The recipes in [`https://kapkan.io/docs/network-integration`](https://kapkan.io/docs/network-integration)
are executed here before they are written down — the guide never documents a
command that was not run against a real kernel. This directory is that harness.

Two scripts, run in a privileged container on the Docker Desktop linuxkit kernel
(6.12; the same kernel `make dataplane-test` uses):

- **`plumbing.sh`** — the pure-network recipes, no kapkan needed: GRE diversion +
  MSS clamping (with the failure signature — handshakes complete, large responses
  stall), IPIP, L2 bridged insertion, the `rp_filter` asymmetric-return trap, and
  the route-leaking (policy-routing) return path: victim-bound traffic goes back
  over a GRE or IPIP tunnel, while a rule on the victim's *source* fails. Each
  recipe builds a throwaway netns topology, asserts the outcome, and tears it
  down.

  ```sh
  docker run --privileged --rm -v "$PWD:/w" -w /w debian:12-slim \
    sh -c 'apt-get update -qq && apt-get install -y -qq iproute2 iptables \
           iputils-ping curl python3 procps >/dev/null \
           && bash engine/scripts/labnet/plumbing.sh'
  ```

- **`scrub-loop.sh`** — the full control loop on real kernel objects: a kapkan
  brain detects a flowgen attack, escalates to divert toward a managed node, and
  a real `kapkan scrub` agent attaches XDP to a veth and installs the drop rules.
  Needs the `kapkan` and `flowinject` binaries cross-compiled for the container:

  ```sh
  mkdir -p /tmp/lab
  (cd engine && CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -o /tmp/lab/kapkan     ./cmd/kapkan)
  (cd engine && CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -o /tmp/lab/flowinject ./scripts/flowinject)
  docker run --privileged --rm -v /tmp/lab:/lab -v "$PWD:/w" -w /w debian:12-slim \
    sh -c 'apt-get update -qq && apt-get install -y -qq iproute2 curl python3 >/dev/null \
           && KAPKAN=/lab/kapkan FLOWINJECT=/lab/flowinject bash engine/scripts/labnet/scrub-loop.sh'
  ```

  (`GOARCH` matches the host: `arm64` on Apple Silicon, `amd64` elsewhere.)

- **`edge-e1.sh`** — the edge track's E1 acceptance ("protect your own proxy",
  [`engine/docs/edge-spec.md`](../../docs/edge-spec.md)) on real kernel objects: a
  stock nginx behind a kapkan daemon whose **local** XDP data plane meters
  handshakes and enforces source blocks. It proves the three E1 promises end to
  end — a **TLS** ClientHello flood and a **QUIC** Initial flood each shed
  in-kernel per source while a legit client is untouched, and an
  `nginx-exporter`-reported source blocked in XDP within ~1s with a TTL and an
  audit record. The attacker sits *outside* the protected networks on purpose
  (a source inside `networks` is a ban, not a source block). Needs only the
  `kapkan` binary cross-compiled for the container:

  ```sh
  mkdir -p /tmp/lab
  (cd engine && CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -o /tmp/lab/kapkan ./cmd/kapkan)
  docker run --privileged --rm -v /tmp/lab:/lab -v "$PWD:/w" -w /w debian:12-slim \
    sh -c 'apt-get update -qq && apt-get install -y -qq \
             iproute2 nginx openssl curl python3 procps iputils-ping >/dev/null \
           && KAPKAN=/lab/kapkan bash engine/scripts/labnet/edge-e1.sh'
  ```

  Unlike the pcap block-rate suite (detector-driven mitigation, replayed
  captures), this exercises the *operator*-driven path — static payload rules
  and the source-block API — with real TLS/QUIC traffic, the one shape the
  block-rate fixtures deliberately do not cover.

- **`edge-e2.sh`** — the edge track's E2 acceptance ("fingerprint plane,
  off-path", [`engine/docs/edge-spec.md`](../../docs/edge-spec.md)) on real
  kernel objects: the same nginx behind a kapkan daemon, but now the kernel
  **copies** a bounded, sampled prefix of each TLS ClientHello to userspace, the
  daemon computes **JA4**, and a blocklisted JA4 becomes a source block on the
  existing XDP path. It proves the E2 promises end to end — (A) a TLS client whose
  JA4 is blocklisted is blocked in XDP purely from the copied ClientHello (nginx
  never completes or logs the crafted handshake, so nothing on the terminator
  drove it — off-path); (B) a **QUIC** v1 Initial is DECRYPTED off-path with keys
  derived from its Destination Connection ID, and its `q…` JA4 blocked the same
  way; and (C) the copy volume stays capped under a ClientHello flood (the per-CPU
  sampler sheds most copies while emitting only a bounded few, so the plane never
  becomes its own DoS). Both the ClientHello and the QUIC Initial are fixed records
  whose JA4 is computed by `engine/internal/fingerprint` from the exact wire bytes,
  so packet and blocklist cannot drift. Same one-binary recipe as E1:

  ```sh
  mkdir -p /tmp/lab
  (cd engine && CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -o /tmp/lab/kapkan ./cmd/kapkan)
  docker run --privileged --rm -v /tmp/lab:/lab -v "$PWD:/w" -w /w debian:12-slim \
    sh -c 'apt-get update -qq && apt-get install -y -qq \
             iproute2 nginx openssl curl python3 procps iputils-ping >/dev/null \
           && KAPKAN=/lab/kapkan bash engine/scripts/labnet/edge-e2.sh'
  ```

  A reader-initiated JA4 block is logged, metered, and written to the audit store
  as a `source="auto"` `source_block` record (the app's Blocker adapter attributes
  it to the engine, not an operator). This rig runs with storage disabled (no
  ClickHouse), so it asserts the reader's block log rather than the audit row.

- **`edge-e5.sh`** — the edge track's E5 acceptance ("QUIC/HTTP-3 in earnest",
  [`engine/docs/edge-spec.md`](../../docs/edge-spec.md) §8) with a **real HTTP/3**:
  the E4 rig's topology on **Debian 13** (stock nginx 1.26.3 with the HTTP/3
  module, curl 8.14.1 with HTTP3 — no third-party repository), the brain inside
  the edge netns with its **XDP data plane on the edge's interface** in front of
  nginx's UDP/443, and a second node whose `nginx -V` is wrapped to hide the
  module. Arms A–M of the E5 plan's acceptance table (G, shared ticket keys, is
  absent: E5.6 was cut): per-zone h3 as the slow path and nothing else reloading;
  decisions and the rung over h3; **Retry** seen by `h3probe` and by tcpdump,
  tokens outliving a reload because the host key does; the Initial-rate cap
  shedding a flood in-kernel while a real handshake completes; 0-RTT provably
  off; the **kill lever** (drop UDP/443) with clients back on TCP within a
  second, previewed in dry-run; fail-static across the brain's death and a node
  restart; honest degrade on the wrapped node beside a serving one; h3 vs h2
  p50; MTU 1200 breaking h3 cleanly; the `advertise: false` canary. Needs
  `kapkan`, Pebble and `h3probe` (from `engine/hack/h3probe`, its own module)
  cross-compiled for the container:

  ```sh
  mkdir -p /tmp/lab
  (cd engine && CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -o /tmp/lab/kapkan ./cmd/kapkan)
  (cd engine/hack/h3probe && CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -o /tmp/lab/h3probe .)
  git clone --depth 1 https://github.com/letsencrypt/pebble /tmp/pebble-src \
    && (cd /tmp/pebble-src && CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -o /tmp/lab/pebble ./cmd/pebble)
  docker run --privileged --rm -v /tmp/lab:/lab -v "$PWD:/w" -w /w debian:13-slim \
    sh -c 'apt-get update -qq && apt-get install -y -qq \
             iproute2 nginx openssl curl python3 procps iputils-ping ca-certificates tcpdump >/dev/null \
           && KAPKAN=/lab/kapkan PEBBLE=/lab/pebble H3PROBE=/lab/h3probe bash engine/scripts/labnet/edge-e5.sh'
  ```

  The run's logs, rendered configurations and the Retry pcap land in
  `/tmp/lab/logs/`; the recorded h3-vs-h2 figures are the source of the §8
  acceptance paragraph.

- **`edge-e6-anycast.sh`** — the edge track's E6.9 acceptance ("one address,
  many nodes", [`engine/docs/edge-spec.md`](../../docs/edge-spec.md) §8) and the
  transcript behind every command and number in the anycast/ECMP guide. This is
  the first rig with a **real router hop**, because the kernel's
  `fib_multipath_hash_policy` is itself the subject: a `rtr` netns forwards one
  VIP `/32` to two nodes as an ECMP route over two point-to-point legs, and the
  policy is switched per arm. Each node holds the VIP on `lo`, runs stock nginx
  under `unshare -u` so its `$hostname` names the node, and runs its own
  `kapkan edge` with its own state, sockets, pid file and **its own agent token
  bound with `api.tokens[].node`** — the guide asks for one token per node, so
  the rig models exactly that. The brain lives in its own netns and is reached
  only by unicast; the Pebble CA resolves the zone to the VIP, so every HTTP-01
  validation crosses the hash. There is no XDP here — routing and per-node
  ceilings are the subject, not the data plane.

  A request is attributed to the node that served it two ways, each used where
  it is honest: per-node `/metrics`, and `add_header X-Kapkan-Node $hostname
  always;` injected through the zone's `extra_directives_file` (an operator's
  debugging trick, never a product header — and one that does not ride a 429,
  since the render's `@kapkan_denied` declares an `add_header` of its own).

  The arms are the guide's claims: a deterministic **fan-out** (the route pinned
  to one node for the whole issuance, so the other's certificate can only have
  been validated through the challenge the brain fanned out); the two **hash
  forms** (layer 3 pins one client to one node, layer 4 spreads it over both —
  over TCP and over HTTP/3, since the same policy hashes the UDP 4-tuple); the
  **per-node ceilings**, whose L3-vs-L4 shares are recorded with each batch's
  duration beside them (the bucket admits `rps + rps·T` over a batch of `T`
  seconds, so the ratio is a range and is asserted as one) because they are
  the guide's "up to N× the ceiling" — and because the two hash forms differ
  in kind, not only in degree: under L4 the refusals are diluted and the
  source is still reported `allow`, while under L3 they all land on one node,
  cross the rollup's flood rule there and promote that source to a **table
  denial** for `DenyTTL`, which anyone choosing a low per-node `rps` under the
  recommended L3 hash has to know; a node **dying with nobody withdrawing**,
  then the same node behind a downed link (a dead nexthop needs no operator, a
  dead node does) and the withdrawal as the RIB effect it is, timed; the
  **withdrawal rule** the guide carries since E7.0: nothing listening on the
  node's own `:443`, three periods running, is the one withdrawal — the
  loopback probe (`curl -q --noproxy '*' -sk -o /dev/null -m2
  https://127.0.0.1/`) refused while `ss -Hltn 'sport = :443'` lists no
  listener, the loop doing hold, hold, withdraw on a dead nginx — and
  `/healthz` 503 only holds back an announce: it turns 503 within 1.5 s of
  nginx dying, also with the brain black-holed from that node and its report
  stuck in flight, which is the one case that shows the liveness check on a
  one-second tick of its own, whatever `controller.report_interval_seconds`
  says (this rig reports every second, so the plain kill met that bound on
  1.8's report tick too); `converged:false` no, the inventory's `alive` no;
  the **negative control** (arm E2), on both nodes at once: the zone's rung
  `manual` by the lever and the origin stopped, where the 1.8.0 loop's
  predicate (`/healthz` 200 and a `curl -sf` of the zone through the node's
  own `:443`) gets the rung's 403 and says withdraw on both while the VIP
  completes every TLS handshake through the hash, then (E2b) the lever lifted
  with the origin still stopped, where the same probe reaches the dead
  origin, gets nginx's 502 and says withdraw on both again, the E7.0 rule
  announcing on both throughout; the brain dead, and back at the nodes' next
  poll —
  bounded by the poll's own backoff, 1 s doubling to 30 s, never by
  `stale_after`; the two **cross-node facts** (a TLS session is not resumable
  on the other node, whose own cache is shown to resume first so the claim is
  not vacuous; a clearance cookie is honoured there); and **MTU** 1200 on one
  leg, which takes HTTP/3 away from a client for the *whole* shared address
  rather than for that node's share of it, because a path MTU is cached per
  destination. Arm G also found the one product defect these runs turned up,
  since fixed: as rendered, a TLS session resumed on no node at all, because
  OpenSSL looks a session up through the SSL context of the address's default
  server and kapkan's catch-all carried no `ssl_session_cache` (TLS 1.3 was in
  the same position — with `ssl_session_tickets off` nginx issues stateful
  tickets looked up in that same cache). The arm now asserts the fix — a
  session is `Reused` on its own node with the catch-all in place, on either
  node, and `New` on the other — and still exercises the supported
  `omit_catch_all` knob, under which the same holds, so the cross-node claim
  above is not accidentally true.
  Needs `kapkan` and Pebble cross-compiled for the container (from the repo
  root):

  ```sh
  mkdir -p /tmp/lab
  (cd engine && CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -o /tmp/lab/kapkan ./cmd/kapkan)
  git clone --depth 1 https://github.com/letsencrypt/pebble /tmp/pebble-src \
    && (cd /tmp/pebble-src && CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -o /tmp/lab/pebble ./cmd/pebble)
  docker run --privileged --rm -v /tmp/lab:/lab -v "$PWD:/w" -w /w debian:13-slim \
    sh -c 'apt-get update -qq && apt-get install -y -qq \
             iproute2 iptables nginx openssl curl python3 procps iputils-ping ca-certificates tcpdump util-linux >/dev/null \
           && KAPKAN=/lab/kapkan PEBBLE=/lab/pebble bash engine/scripts/labnet/edge-e6-anycast.sh'
  ```

  `ANYCAST_BGP=1` adds a stretch arm, **outside** the acceptance path, that
  installs bird2 and runs the guide's E7.0 loop verbatim (but for the status
  port and the birdc socket) against a real speaker on each node, peering with
  the router over direct eBGP from an announce protocol declared `disabled`.
  nginx is killed on one node just as its loop begins a `sleep 1`, so the
  withdrawal is timed in refusals: the node leaves the router's FIB on the
  third, 2.5–3.5 loop periods after the kill (the period measured on the loop
  itself; the second refusal would read about two periods, the fourth about
  four), and returns with nginx. A refused document and arm E2's two causes
  withdraw nothing, while both loops stay alive and are each seen calling
  `birdc enable` at least three times over each five-second look (a loop that
  announces every period makes about five). The run's logs and the recorded numbers land in `/tmp/lab/logs/`
  (`numbers.txt` and `arm-c.txt` are what the guide quotes); each arm's lines
  in `numbers.txt` end with its pass/fail count, so quote nothing from an arm
  marked `FAILED`.
  The shipped consumer and the verdict it reads are accepted by
  `edge-e7-steer.sh` below; this arm keeps the E7.0 loop only until the
  guide drops it.

- **`edge-e6.sh`** — the edge track's E6 acceptance ("the fleet as a product",
  [`engine/docs/edge-spec.md`](../../docs/edge-spec.md) §8): tenancy,
  token↔node binding, placement and the edge history on the E5 topology, with
  a **real ClickHouse** beside the brain (its binary extracted from the image
  CI's `storage-clickhouse` job pins; the rig prints the version it ran
  against) and no XDP. Two nodes, five zones under four hostgroups (one no
  node lists, one carrying a tenant) and two tenants, seven token names with
  six configured at a time. The arms follow the E6 plan's acceptance map:
  byte-identity of an unscoped fleet's documents; migration from one shared
  agent token to one bound token per node with no install and fail-static
  (TLS, h3, local 429s) in between; binding refusing another node's name on
  every route of both channels and saving nothing; the operator's
  presence-free preview; tenancy as a non-event for the nodes; default-deny
  tenant views, the tenant's lever with its audit rows, no existence oracle, a
  relabel following the file, a zone/hostgroup tenant mismatch and a zone
  removed under a live token refused; rows landing once, an idle deciding zone
  writing no decided window (only the CA's undecided probe windows), telling
  sources only, the read API equal to SQL and default-deny, the node's
  chronology as events, forged reports re-stamped/dropped/capped, ClickHouse
  stalled and then dead under a report burst (`204` in under 50 ms, drops and
  errors both counted, no back-fill), retention, storage off byte-identical
  (same documents, no install, no packet to ClickHouse); placement rendering a
  zone only where placed, fan-out only to the serving nodes, `unserved`, the
  lever by placement, impossible configurations never going live, fail-static
  under a wrong rebind, moving a zone, the brain dead and back, nothing to steal
  in the three tables. Three rows of the plan's table are met differently
  from their wording, for product reasons the script comments state: a
  relabel to an unused tenant is accepted (a tenant is made by its zones), the
  source-cap proof uses 150 sources (1 000 exceed the 64 KiB report cap and
  are `413`), and a node outside a zone's placement closes the connection on
  :80 (`return 444`) rather than answering 404. Needs `kapkan`, Pebble and the
  ClickHouse binary in `/tmp/lab`:

  ```sh
  # kapkan and Pebble as above, plus the ClickHouse binary:
  c=$(docker create clickhouse/clickhouse-server:25.8) && docker cp "$c:/usr/bin/clickhouse" /tmp/lab/clickhouse && docker rm "$c"
  docker run --privileged --rm -v /tmp/lab:/lab -v "$PWD:/w" -w /w debian:13-slim \
    sh -c 'apt-get update -qq && apt-get install -y -qq \
             iproute2 iptables nginx openssl curl python3 procps iputils-ping ca-certificates tcpdump >/dev/null \
           && KAPKAN=/lab/kapkan PEBBLE=/lab/pebble CLICKHOUSE=/lab/clickhouse bash engine/scripts/labnet/edge-e6.sh'
  ```

  The rig prints the ClickHouse version it ran against and the bytes per row
  from `system.parts` (a short run's parts — an order of magnitude, not a
  figure); logs, the rig's zones/brain/node yaml in their final state, both
  nodes' live nginx renders, the per-node documents and the table dumps land in
  `/tmp/lab/logs/`.

- **`edge-e7-steer.sh`** — the edge track's E7.5 acceptance
  ([`engine/docs/edge-spec.md`](../../docs/edge-spec.md) §8, milestone E7):
  self-steering as shipped, a node's own damped verdict read by the
  operator's speaker, with **real bird2** on a router and on both nodes
  (direct eBGP, BFD, one static per address declared `disabled`) and the
  shipped `kapkan-steer-bird` run verbatim from the checkout as root in each
  node's namespace — no systemd, its `birdc` and `curl` observed through
  PATH shims only. Two addresses share both nodes; every route the router
  carries comes from bird, and every timing is read from the router's own
  `ip -ts monitor route`. The arms: watch mode runs no `birdc` at all and
  `-wait` exits 10 on it; a new address stays out until `-s undrain -force`
  while the second node joins by itself once its certificates — the shared
  zone's validated through the other node, by fan-out, while the route
  points there — answer TLS, and not while one of its two zones still waits
  for its certificate; nginx killed takes a node out of the router's FIB in
  2853–3075 ms and a restart under 1.5 s moves nothing; a drain is withdrawn
  in the period that reads it (793–883 ms from the command), survives a
  restart and returns after ten ticks with no hold-down; the hold-down
  doubles 10, 20, 40, 60 s; the consumer's own safety fires on the third
  refusal with kapkan edge dead or stopped; kapkan edge dead on both nodes
  for a minute, restarted, or restarted from a copy of its binary, moves
  nothing (no upgrade between versions is run); BFD takes a black-holed
  node out in 233–289 ms and the hold timer in 8118–8792 ms; the router's
  guard filters a bogus /24 and 0/0, and a receive limit disables a session
  that floods it, back only on `birdc enable` once the node is fixed;
  `birdc configure` costs 516–1014 ms of one node's share; the brain's
  inventory marks an unread verdict after 30 s and a node's claim stale after
  a minute of lost reports while it still polls, raises common-cause advice
  when both nodes withdraw one address for one reason and clears it a minute
  after the first returns, records each verdict change as an event (with
  ClickHouse), and changes no document, installs nothing, bans neither
  address and names neither in its log outside the advice (its own BGP
  speaker is not peered with the router in this rig); twenty idle seconds
  of probes complete no handshake and write no log line above info. The
  **negative control** is the v1.8 rule in watch mode beside it: under the
  lever, a stopped or black-holed origin and a renamed pid file it says
  withdraw on both nodes (under a flood's zone-wide challenge, on each node
  that turned it on) while the router's routes stay byte-identical; with the
  brain dead or dropped, a refused document, a vanished certificate or QUIC
  blocked it says announce too. One **honest exception**: a zone moved away
  from a node by placement leaves that node announced (a closed gate only
  warns an announced address), so half the hash fails TLS for that name until
  the operator drains the node — the v1.8 rule is right there, once. A
  stretch arm, run last, puts ExaBGP on one node in place of bird and drives
  the same verdict through `kapkan edge -steer`. Needs `kapkan`, Pebble and
  the ClickHouse binary in `/tmp/lab`:

  ```sh
  # kapkan and Pebble as for edge-e6-anycast.sh, ClickHouse as for edge-e6.sh, then:
  docker run --privileged --rm -v /tmp/lab:/lab -v "$PWD:/w" -w /w debian:13-slim \
    sh -c 'apt-get update -qq && apt-get install -y -qq \
             iproute2 iptables nginx openssl curl python3 procps iputils-ping ca-certificates tcpdump util-linux bird2 exabgp >/dev/null \
           && KAPKAN=/lab/kapkan PEBBLE=/lab/pebble CLICKHOUSE=/lab/clickhouse bash engine/scripts/labnet/edge-e7-steer.sh'
  ```

  A run takes about 25 minutes. `ARMS="C J"` runs the setup, the
  bootstrap and those arms only, and `P_EVENTS=0` runs without ClickHouse
  (the brain's events are then not checked): a partial run that passes exits
  3, never 0. `WATCHDOG_S` caps the run (by default twice the selected arms'
  budget); a run it stops, like any run that does not finish, fails. Every
  number is recorded with the container's `load1`; where that is a VM's
  (Docker Desktop), a loop outside the container that appends
  `EPOCH LOAD1 LOAD5 LOAD15` from the host's `uptime` to
  `/tmp/lab/host-load.txt` every 10 s adds the host's. The loop must open
  the file for each line (`echo … >> /tmp/lab/host-load.txt` inside it):
  Docker Desktop does not show the container lines appended through a
  descriptor kept open; a sample over 30 s old, or one it cannot read, is
  recorded as `-`. The logs and `numbers.txt` land in `/tmp/lab/logs/`;
  quote nothing from an arm marked `FAILED`.

## Never two rigs at once

Each of these scripts owns the whole container's network namespaces, `/etc/hosts`
and its `/tmp`, and several bind privileged ports. Check `docker ps` for a
running privileged `debian:13-slim` before starting one — another session may be
part-way through one of them (`edge-e5.sh`, `edge-e6-anycast.sh`, `edge-e6.sh`,
`edge-e7-steer.sh`) — and wait for it to finish.

## VRF

The return-path recipe is verified with **policy routing** (route-leaking:
`ip rule add to <victim prefix>` + a dedicated table), the portable form that works on every kernel
with `CONFIG_IP_MULTIPLE_TABLES`. A VRF *device* gives the same isolation as a
cleaner abstraction on kernels built with `CONFIG_NET_VRF` — which the linuxkit
kernel is not — so the guide presents VRF as a variant of the verified
route-leaking recipe, not as a separately lab-run transcript.
