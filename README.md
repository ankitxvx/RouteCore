# RouteCore

A C++20 BGP-4 routing daemon for Linux. RouteCore establishes eBGP and iBGP sessions, selects paths, advertises changes to peers, and optionally installs learned routes into a dedicated Linux routing table through Netlink.

**Status — lab MVP.** The main use case is a small IPv4 routing lab. The default demo runs two local routers on loopback, needs no root privileges, and leaves kernel routes alone.

**Verified locally** on Ubuntu 24.04 under WSL2 with FRRouting 8.4.4. All 114 unit tests and 13 integration tests passed in both release and ASan/UBSan builds. The integration suite includes 100 concurrent peers and an ICMP check over a BGP-learned route.

[Quick start](#quick-start) · [Configuration](#configuration) · [CLI](#cli) · [FRRouting lab](#frrouting-lab) · [Benchmarks](#benchmarks) · [Limitations](#limitations)

## Quick start

Use Linux or WSL2 with a C++20 compiler and CMake 3.20 or newer. From the repository root on Ubuntu 24.04, run

```bash
sudo apt-get update
sudo apt-get install -y g++ cmake ninja-build
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel
bash scripts/demo.sh
```

The demo starts AS 65000 and AS 65001, waits for route exchange, prints the selected routes, and stops both processes. It needs free loopback ports 11790 and 11791.

```text
AS 65000                                  AS 65001
127.0.0.1:11790  <------- eBGP ------->  127.0.0.2:11791
203.0.113.0/24                            198.51.100.0/24
```

Look for `Established` and an asterisk beside `198.51.100.0/24`. That prefix came from AS 65001. The asterisk marks a selected path.

### Explain a routing decision

Run `bash scripts/demo.sh --explain` to start three routers on loopback ports 11790–11792. Two neighbors advertise the same prefix. The [import policy](examples/dual-peer.conf) raises LOCAL_PREF for the route from AS 65001. The demo queries `show bgp explain 198.51.100.42`, stops the preferred neighbor, queries again and cleans up the lab.

```text
Both peers advertise 198.51.100.0/24
198.51.100.0/24  candidates 2  selected 1
Primary  127.0.0.2 via 127.0.0.2
Excluded 127.0.0.3 via 127.0.0.3  lower LOCAL_PREF (100 vs 200)
Stopping the preferred peer
198.51.100.0/24  candidates 1  selected 1
Primary  127.0.0.3 via 127.0.0.3  (only eligible path)
```

The command runs the selection algorithm on current candidates without changing the routing table. It labels the primary path, additional ECMP paths and the reason each alternative lost. Only routes retained after import policy and loop checks are visible. Withdrawn and rejected routes have no history here.

### Watch a withdrawal

Keep the two processes running in separate terminals instead of using the demo script.

```bash
# Terminal 1
ROUTECORE_SOCKET=edge build/routecore run examples/peer.conf
```

```bash
# Terminal 2
build/routecore check examples/routecore.conf
build/routecore run examples/routecore.conf
```

In a third terminal, run `build/routecore show bgp routes`. Stop the first process with Ctrl+C and run the command again. The learned route disappears while the locally originated prefix remains. Restart the first process to see automatic reconnection.

## Architecture

```mermaid
flowchart TD
    P[Configured BGP peers] <-->|TCP| E[epoll event loop]
    E --> S[Per-peer state machine and timers]
    S --> D[OPEN and UPDATE decoder]
    D --> I[Import policy and loop checks]
    I --> R[Adj-RIB-In by prefix and peer]
    R --> B[Best-path selection]
    N[Linux link and address events] --> B
    B --> L[Loc-RIB and IPv4 Patricia trie]
    L --> F[Optional Netlink FIB]
    L --> O[Export policy and Adj-RIB-Out]
    O --> E
```

A single event loop owns the sessions and routing table. It handles partial TCP frames, queued writes, simultaneous connection attempts, retry timers, negotiated hold times and keepalives. Each session progresses through Idle, Connect or Active, OpenSent, OpenConfirm and Established. On failure, the daemon removes that peer's candidates and re-evaluates affected prefixes.

The decoder supports OPEN, UPDATE, KEEPALIVE, NOTIFICATION and ROUTE-REFRESH, including four-octet ASNs. It implements selected [RFC 7606](https://www.rfc-editor.org/rfc/rfc7606.html) recovery rules. For example, an invalid ORIGIN withdraws the affected announcements. An invalid message marker triggers a NOTIFICATION and session reset. The baseline protocol reference is [RFC 4271](https://www.rfc-editor.org/rfc/rfc4271.html).

### How RouteCore selects a path

1. Reject local-AS loops, incorrect first ASes on eBGP, reflector loops and routes denied by import policy. Keep unreachable candidates out of the selected set.
2. Prefer locally originated networks, then higher LOCAL_PREF, shorter AS_PATH and lower ORIGIN. Each AS_SET counts as one hop.
3. Compare MED within each neighboring AS. The lowest value wins within that group. Missing MED counts as zero.
4. Prefer eBGP, then the lowest originator or router ID, shorter cluster list and lowest peer address.
5. With ECMP enabled, retain additional paths with the same session type, AS_PATH and MED and distinct next hops. Advertise a single primary path.

IPv4 longest-prefix lookup uses a compressed binary Patricia trie. A per-peer index helps remove lost paths. Outbound advertisements are suppressed when the exported attributes are unchanged.

## Configuration

The daemon reads a whitespace-separated file at startup. Lines can contain `#` comments. Validate edits with `build/routecore check FILE` and restart to apply them.

```text
router 65000 192.0.2.1
listen 127.0.0.1 11790
hold 9
retry 1

map receive permit 198.51.100.0/24 pref 150
map announce permit 203.0.113.0/24
peer 127.0.0.2 65001 port 11791 in receive out announce
network 203.0.113.0/24
```

| Directive | Behavior |
| --- | --- |
| `router ASN ROUTER_ID` | Required local ASN and IPv4 router ID |
| `listen ADDRESS PORT` | Local TCP listener, default `0.0.0.0 179` |
| `peer ADDRESS ASN` | Allow a specific IPv4 neighbor. Matching local and remote ASNs select iBGP |
| `network CIDR [med N]` | Originate a network unconditionally. Ensure the destination is actually reachable in the lab |
| `hold SECONDS` | Default 90. Set zero to disable hold and keepalive timers, or use at least 3 seconds |
| `retry SECONDS` | Outbound retry delay, default 5 |
| `map NAME permit\|deny CIDR [pref N] [med N]` | First matching rule applies to the prefix and its more-specifics. A named map denies unmatched routes |
| `ecmp N` | Maximum of 1–32 equal paths, default 1 |
| `fib-table ID` | Enable kernel writes to a dedicated table numbered 1–252. Disabled by default |
| `cluster-id ADDRESS` | Reflector cluster ID, defaults to the router ID |
| `ipv6-next-hop ADDRESS` | IPv6 next hop for peers with the experimental `ipv6` option |

Peer options include `port N`, `source ADDRESS`, `passive`, `next-hop-self`, `in MAP`, `out MAP`, `client` and `ipv6`. Passive peers accept inbound connections only. Without a map, import and export are permissive subject to BGP loop and propagation checks. Use explicit policy for every external peer outside the demo.

### Linux forwarding

Use a private network namespace and an **empty, dedicated table** for FIB experiments. Kernel writes require `CAP_NET_ADMIN`. RouteCore uses protocol BGP and metric 4271 and can replace conflicting entries. It does not add policy routing rules or enable system-wide forwarding. The forwarding test adds a destination-specific rule inside its disposable namespace.

Interface and address changes trigger next-hop re-evaluation. Only directly connected next hops on running interfaces are eligible. On orderly shutdown, RouteCore requests removal of acknowledged routes. Inspect the kernel separately with `ip route show table 201` when using table 201.

## CLI

Run these commands in the same network namespace and as the same user as the daemon. Set `ROUTECORE_SOCKET` to the same value on both sides when running multiple instances. It names a Linux abstract Unix socket.

```bash
build/routecore show bgp summary
build/routecore show bgp neighbors
build/routecore show bgp routes
build/routecore show bgp prefix 198.51.100.0/24
build/routecore show bgp prefix 198.51.100.42
build/routecore show bgp explain 198.51.100.0/24
build/routecore show bgp explain 198.51.100.42
build/routecore show fib
build/routecore show statistics
build/routecore refresh 127.0.0.2
```

A CIDR query inspects that exact prefix, including candidates with unreachable next hops. A bare address performs longest-prefix matching against selected paths. If the address returns `no match`, use the CIDR form to check for unreachable candidates. `show fib` displays acknowledged Netlink operations. `refresh` requests a new advertisement from a peer that negotiated route refresh.

## FRRouting lab

The full suite uses GoogleTest, pytest, Linux network namespaces and real FRRouting `bgpd` processes. The Ubuntu FRR package can start a system service during installation. Use a disposable development environment for the lab. The tests start their own instances with separate configuration and VTY sockets.

```bash
sudo apt-get install -y libgtest-dev libbenchmark-dev python3-pytest frr iproute2 iputils-ping util-linux
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=ON -DBENCHMARKS=ON
cmake --build build --parallel
ctest --test-dir build --output-on-failure
bash scripts/test-netns.sh -rs
```

The script creates a fresh network namespace. On hosts that restrict unprivileged user namespaces, run `sudo bash scripts/test-netns.sh -rs` in the lab. Check for skipped tests if `bgpd` is missing. The suite looks in PATH and `/usr/lib/frr`.

| Test area | What is checked |
| --- | --- |
| [GoogleTest](tests/unit/core.cpp) | All IPv4 mask lengths, randomized trie operations, message encoding, error handling, best-path ordering, ECMP and reflection |
| [Session tests](tests/integration/test_sessions.py) | Fragmented messages, 100 simultaneous loopback peers, withdrawals, duplicates, alternate paths, AS loops, iBGP split horizon, timer expiry and reconnection |
| [Netlink tests](tests/integration/test_sessions.py) | Kernel ECMP entries, link loss, recovery and withdrawal on a dummy interface |
| [FRR comparison](tests/interoperability/test_frr.py) | Bidirectional advertisements, selected prefixes and AS path in FRR JSON output, refresh request and withdrawal |
| [Forwarding test](tests/interoperability/test_forwarding.py) | Two namespaces linked by veth. Learn a /32 from FRR, install it in table 201, ping the destination and remove the route when FRR stops |

The loopback FRR configuration permits a loopback next hop for that test only. The veth test uses ordinary unicast addresses.

### Sanitizers

```bash
cmake -S . -B build-asan -G Ninja -DCMAKE_BUILD_TYPE=Debug \
  -DBUILD_TESTING=ON -DSANITIZERS=address,undefined
cmake --build build-asan --parallel
UBSAN_OPTIONS=halt_on_error=1 build-asan/unit
ROUTECORE_BIN="$PWD/build-asan/routecore" UBSAN_OPTIONS=halt_on_error=1 bash scripts/test-netns.sh
```

[GitHub Actions](.github/workflows/ci.yml) defines release and ASan/UBSan jobs.

## Benchmarks

With `BENCHMARKS=ON`, run

```bash
build/workload --benchmark_repetitions=3 --benchmark_out=build/results.json --benchmark_out_format=json
```

The following medians come from [three local runs](benchmarks/results/wsl2.json) on an AMD Ryzen 5 7235HS with eight logical CPUs exposed to WSL2, Ubuntu 24.04, GCC 13.3 and CMake Release (`-O3 -DNDEBUG`). The packaged Google Benchmark 1.8.3 library reported a debug build, which may affect timings. The host name was removed from the JSON.

| Single-threaded workload | Median result |
| --- | ---: |
| Patricia lookup with 1,000,000 IPv4 /24s | 696,262 lookups/s |
| Sampled lookup latency, p50 / p95 / p99 | 1.277 / 1.833 / 2.163 µs |
| Insert 1,000,000 routes into an empty RIB | 1.25 million routes/s |
| Decode an UPDATE carrying 256 /24s | 51.7 million prefixes/s |
| Withdraw 10,000 preferred paths with backups available | 1.72 ms elapsed |

The [benchmark source](benchmarks/workload.cpp) uses sequential /24s and replays 65,536 seeded random hits. Percentiles include clock overhead. Rates use CPU time. Insertion shares one path and excludes table destruction. UPDATE timing covers decoding only. Failover timing excludes setup, sockets, policy, export and kernel writes. The 5 million lookups/s and sub-microsecond p99 targets remain open.

## Limitations

- The MVP is intended for isolated labs. It lacks session authentication, prefix limits, persistent state and production hardening.
- Reachability uses connected networks. Recursive IGP resolution and reconciliation after external changes to kernel routes are outside the MVP. Netlink acknowledgments are synchronous.
- IPv6 MP-BGP over IPv4 transport and route reflection have limited unit coverage. The EVPN codec carries opaque route payloads. The project does not implement an EVPN forwarding plane.
- BFD, BMP, graceful restart recovery, full RFC error coverage and Containerlab orchestration remain future work. The reproducible lab uses Linux namespaces.

## Source map

| Directory | Responsibility |
| --- | --- |
| [src/bgp](src/bgp) | Wire format, capability negotiation and UPDATE validation |
| [src/net](src/net) | epoll, session lifecycle, timers, export and CLI handling |
| [src/rib](src/rib) | Patricia trie, candidate tracking and path selection |
| [src/policy](src/policy) | Configuration, route maps and export policy |
| [src/fib](src/fib) | Linux interface monitoring and Netlink route operations |
| [examples](examples) | Runnable loopback configurations |
| [tests](tests) | Unit, session, forwarding and interoperability tests |
| [benchmarks](benchmarks) | Google Benchmark workloads and raw measurements |
