# Windows Registered I/O with the complete CoAP App

A synchronous Windows Registered I/O (RIO) prototype used 55.8–62.4% of the original server CPU at capacity. Each of the four paired medians exceeds the 50% target. The prototype runs the complete App at `36e3b41`, including message handling, retransmission, bounded admission and established OSCORE. It serves one IPv4 loopback socket on a dedicated thread. The released Tokio adapter still supplies the asynchronous interface. [Direct comparison with the original](WINDOWS-RIO-ORIGINAL-CAPACITY-20261204.json.gz)

## Direct comparison against the original

The candidate and two launches of the original `b8f44fa` ran in all six orders for each workload. A frozen client checked the response and completed both ACKs for every exchange. Each 4 KiB read needed four exchanges. Across 72 windows the client completed all 1,130,400 reads with 3,859,200 datagrams in each direction. CPU is charged process time per verified read. The percentages are medians of the six within-round ratios. The CPU columns are medians of per-window measurements.

| Capacity workload | Original server µs | RIO server µs | RIO as % of original | Rounds at or below half | Original / RIO client µs | Original / RIO reads/s |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 64 B unprotected | 25.39 | 14.00 | 55.8% | 2/6 | 25.39 / 23.44 | 39,258 / 42,417 |
| 4 KiB unprotected | 105.57 | 62.29 | 58.4% | 2/6 | 106.63 / 92.91 | 9,383 / 10,645 |
| 64 B established OSCORE | 27.67 | 17.25 | 62.4% | 0/6 | 27.67 / 26.69 | 36,374 / 37,581 |
| 4 KiB established OSCORE | 122.47 | 72.85 | 60.0% | 1/6 | 123.52 / 115.08 | 8,065 / 8,682 |

Server CPU and server cycles fell below both original launches in all 24 paired rounds. RIO throughput exceeded both in 23. Against the mean of the two original launches, the four CPU ratios in table order were 55.1%, 58.7%, 62.4% and 59.7%. The unprotected 64 B p99 increased by 2.47 µs against 2.35 µs between identical launches. The other three paired p99 changes fell inside their respective identical-launch variation. [Both roles, timing windows, wire checks and executable identities](WINDOWS-RIO-ORIGINAL-CAPACITY-20261204.json.gz)

## At 800 verified reads per second

The same historical executables ran in six orders per workload at 800 starts/s. Across 72 windows the client completed 460,800 reads and exchanged 2,304,000 datagrams in each direction. Seventy starts missed a pacing period and all scheduled reads completed. Each process CPU tick represents 2.44 µs per read in a 6,400-read window.

| Workload | Original / RIO server µs | RIO as % of original | RIO as % of two-original mean | Rounds at or below half original | Original / RIO client µs |
| --- | ---: | ---: | ---: | ---: | ---: |
| 64 B unprotected | 64.70 / 34.18 | 62.0% | 54.8% | 2/6 | 76.90 / 68.36 |
| 4 KiB unprotected | 198.97 / 98.88 | 52.3% | 52.9% | 2/6 | 219.73 / 178.22 |
| 64 B established OSCORE | 89.11 / 26.86 | 31.0% | 40.4% | 5/6 | 106.20 / 62.26 |
| 4 KiB established OSCORE | 217.29 / 104.98 | 49.3% | 48.4% | 3/6 | 244.14 / 185.55 |

Both OSCORE medians met the 50% target at this offered load. The 4 KiB result was close to the threshold and reached it in three of six rounds. The unprotected medians exceeded the target at both sizes. RIO reduced paired p99 by 16.90 and 88.55 µs for unprotected 64 B and 4 KiB reads, and by 21.05 and 61.72 µs under OSCORE. All four changes exceeded the corresponding variation between identical launches. [Paced results and executable identities](WINDOWS-RIO-ORIGINAL-PACED-20261204.json.gz)

## Comparing sockets on current code

A different cohort used one executable with three transport modes. Tokio and its identical repeat ran the existing async loop. Ordinary Winsock and RIO ran the same synchronous App loop, using the same handler, entropy source, body pools and protocol deadlines. All modes used four 1,472-byte RX slots, four 1,472-byte TX slots, eight duplicate entries and four Observe entries. Each had one RX and two TX body slots sized to the representation rounded up to 1 KiB. The client completed 1,004,800 capacity reads. Each table entry shows the median for its transport. [Controls and per-window costs](WINDOWS-RIO-APP-20261204.json.gz)

| Capacity workload | Server µs, Tokio / ordinary / RIO | Client µs, Tokio / ordinary / RIO | p99 µs, Tokio / ordinary / RIO |
| --- | ---: | ---: | ---: |
| 64 B unprotected | 23.76 / 18.23 / 13.02 | 23.76 / 26.37 / 23.76 | 34.00 / 41.50 / 36.95 |
| 4 KiB unprotected | 97.13 / 72.85 / 58.07 | 97.13 / 105.57 / 93.96 | 112.25 / 137.75 / 129.95 |
| 64 B established OSCORE | 26.69 / 20.83 / 14.97 | 26.69 / 29.62 / 27.67 | 32.95 / 45.05 / 46.85 |
| 4 KiB established OSCORE | 119.30 / 95.02 / 78.12 | 119.30 / 131.97 / 120.35 | 166.20 / 204.80 / 187.30 |

At 800 reads/s the client completed another 204,800 four-block reads, with 30 missed pacing periods and zero dropped starts. RIO used 60.7% of mean Tokio server cycles unprotected and 58.1% under OSCORE. Against ordinary synchronous Winsock those ratios were 83.9% and 85.4%. The RIO server's charged CPU was below both Tokio launches in two of four unprotected rounds and all four protected rounds. Its p99 medians were 267.45 µs unprotected and 293.75 µs under OSCORE. The capacity comparison above shows the latency cost at saturation. [Paced results and identical-run controls](WINDOWS-RIO-APP-20261204.json.gz)

## Receive capacity and recovery

With two preposted receives, RIO silently dropped a request in four of six eight-peer bursts and one of six sixteen-peer bursts. Both socket controls returned a CoAP response to every first request. The timed RIO prototype posted sixteen receives using 28 KiB of registered RX memory and one send using a separate 4 KiB allocation. Its inline App including the adapter occupied 13,632 bytes, compared with 12,856 for ordinary Winsock and 13,416 for Tokio. The registered buffers are additional to the RIO App. Both synchronous sockets reported 65,536-byte OS send and receive settings.

At each of 4, 8 and 16 unprotected peers, all three modes admitted three separate confirmable responses and returned explicit 5.03 refusals to the other 1, 5 or 13 peers in every round. After one retransmission of the original request, the respective completion counts were 3, 3 and 6. Every remaining peer completed a serial request with a fresh message ID. RIO also recovered after an oversized datagram, retransmitted an unacknowledged response after 2.898 s and stopped after its ACK. If teardown cannot account for an outstanding completion, the fixture terminates the process. These checks cover the tested burst widths. These measurements used IPv4. Asynchronous cancellation and waking the service from another task remain open for a deployable adapter. [Probe outcomes, registration sizes and build identities](WINDOWS-RIO-APP-20261204.json.gz)

The fixture patch contains the six benchmark file changes that produced the sixteen-receive executable. Applying it to the frozen native fixture reproduced all six measured source hashes. The starting server source SHA-256 was `eff606e5a09aaaf6c5935ae44b773a8757e4a4e23e5f9bb70afc6dd43ad2ec4f` and the starting Cargo.lock SHA-256 was `4260b91ca554d99d036db0d9e7d5b6fe576bd13107580c637d8701ff1fe7e36b`. [Measured benchmark source changes](WINDOWS-RIO-APP-FIXTURE-20261204.patch.gz)

## Receiving directly into the App slot

The first fixture copied each datagram from registered memory into a 1,473-byte adapter buffer, then into the App's RX slot. A second mode held the completed receive descriptor until the App supplied its slot, copied the datagram there once and reposted the descriptor. The adapter shrank from 2,304 to 800 inline bytes. The App including the adapter shrank from 13,632 to 12,128 bytes. Both modes still reserved 32 KiB of registered memory and posted sixteen receives. Each passed six first-request and recovery checks at each of 1, 2, 4, 8 and 16 peers. Both retransmitted an unacknowledged CON and stopped after its ACK.

The client verified 1,130,400 capacity reads across 72 windows. The direct mode’s paired server CPU changes were +0.16 and +5.81 µs/read for unprotected 64 B and 4 KiB reads, and +0.65 and +2.64 µs/read under OSCORE. All four fell inside their identical-launch variation, as did rate and p99. Unprotected 64 B server cycles increased by 751 per read against 673 cycles of variation. The memory saving applies to this synchronous prototype. The original comparison above used the adapter with the intermediate buffer. [Source differences, wire checks, recovery and per-window costs](WINDOWS-RIO-SLOT-20261204.json.gz)

## IPv6 loopback and address ownership

A follow-up fixture bound separate IPv4 and IPv6 sockets and used the Winsock address family to select the address, port and IPv6 scope. The existing registered address buffers fit both layouts. Each socket still posted sixteen receives and used 32 KiB of registered memory. Both socket families delivered empty and 1,472-byte datagrams in both directions, rejected a 1,473-byte input, accepted the next datagram and drained pending receives during teardown. A local address-conversion check preserved scope ID 21. The wire tests used loopback. [Winsock address layout](https://learn.microsoft.com/en-us/windows/win32/api/ws2ipdef/ns-ws2ipdef-sockaddr_inet)

Both receive modes delivered every separate confirmable read at 64 B and 4 KiB, unprotected and under established OSCORE. The client verified 2,048 measured reads and 10,240 datagrams in each direction. With direct slot receive, both address families admitted three simultaneous separate responses at 4, 8 and 16 peers and returned 5.03 to the others. Every remaining peer recovered with its original request or a fresh Message ID. An unacknowledged response retransmitted after 2.605 seconds on IPv4 and 2.317 seconds on IPv6. Its ACK stopped the retry on both. The earlier CPU estimates still describe the IPv4 executable. [Source changes, build identities and functional results](WINDOWS-RIO-IPV6-20261204.json.gz)

## Registered I/O completion notifications

A second full-App prototype used one private completion port per RIO queue on the dedicated server thread. It retained one stable `OVERLAPPED` allocation per queue and armed notifications only after the queue had no ready completion. The waiting thread checked the completion key and the returned pointer before dequeuing the RIO result. The comparison executable also supported the original event notification. Both modes had sixteen posted receive slots, 32 KiB of registered memory, an 832-byte inline adapter and a 12,160-byte App including that adapter. [Microsoft's RIO notification contract](https://learn.microsoft.com/en-us/windows/win32/api/mswsock/ns-mswsock-rio_notification_completion) · [Source diff, executable identities and workload](WINDOWS-RIO-COMPLETION-PORT-20261204.json.gz)

Against two event-mode launches of the same executable, the port mode completed 171 more unprotected 4 KiB reads/s at the paired median. It was faster in all six orders, against 80 reads/s of variation between event launches. Server cycles fell by 7,729 against a spread of 3,222. The corresponding server CPU change was −5.28 µs/read against 7.39 µs/read of variation. All four capacity workloads' paired changes in charged server CPU fell within the event controls' variation. This comparison completed 1,130,400 reads. [Per-role CPU, cycles, throughput and latency](WINDOWS-RIO-COMPLETION-PORT-20261204.json.gz)

The port mode was also paired directly with the original `b8f44fa` Tokio executable and its identical repeat, using a frozen verifier. Percentages are the medians of six within-order server CPU ratios against the named original launch. The two rates were measured separately, with 1,130,400 reads at capacity and 460,800 at 800 reads/s. Each original and each prototype exchange used the same empty ACK, separate CON response and response ACK per block. [Binary hashes, exact wire checks and paired windows](WINDOWS-RIO-COMPLETION-PORT-20261204.json.gz)

| Workload | Server CPU at capacity, original / port (µs/read) | Port / original | Server CPU at 800/s, original / port (µs/read) | Port / original |
| --- | ---: | ---: | ---: | ---: |
| Unprotected 64 B | 25.39 / 13.02 | 51.3% | 78.12 / 46.39 | 56.6% |
| Unprotected 4 KiB | 107.69 / 64.40 | 59.8% | 175.78 / 117.19 | 65.4% |
| Established OSCORE 64 B | 27.67 / 16.60 | 60.0% | 67.14 / 36.62 | 53.0% |
| Established OSCORE 4 KiB | 124.58 / 70.73 | 57.3% | 225.83 / 108.64 | 54.0% |

All eight paired medians were above 50%. At 800/s, changing the denominator to the mean of the two original launches put protected 64 B at 46.6% and protected 4 KiB at 51.4%. Paced unprotected 4 KiB client CPU rose from 179.44 to 205.08 µs/read. Its paired p99 fell by 52.8 µs. These results describe the dedicated IPv4 loopback prototype. The production Tokio adapter and physical ESP32-S3 have separate execution and memory costs.

On IPv4 and IPv6 loopback, the completion-port executable also completed 2,048 untimed reads across two receive modes. Both socket families accepted empty and exact-size packets, rejected oversized input, reused the socket and drained pending receives at shutdown. Bursts of 1, 2, 4, 8 and 16 peers exercised bounded admission. Unacknowledged responses retransmitted at 2.018 s and 2.924 s respectively and stopped after their ACK. [Functional cases and runner](WINDOWS-RIO-COMPLETION-PORT-20261204.json.gz)

## Registered memory per receive

Sizing each remote-address descriptor to the documented `SOCKADDR_INET` requirement shortened a registered receive slot from 1,664 to 1,536 bytes. Sixteen receives fit in six 4 KiB pages. The separate transmit page brings the total to 28 KiB, down from 32 KiB. The App including its adapter occupied 12,160 bytes in both arms. Both kept the 1,472-byte datagram limit, one extra byte for detecting oversize, and 65,536-byte socket send and receive buffers. [Winsock remote-address contract](https://learn.microsoft.com/en-us/windows/win32/api/mswsock/nc-mswsock-lpfn_rioreceiveex) · [Exact fixture change and measurements](WINDOWS-RIO-PACKED-ADDRESS-20261204.json.gz)

Across six orders, the packed executable and two launches of the preceding port executable completed 1,130,400 IPv4 reads and exchanged 3,859,200 datagrams each way. For 64 B and 4 KiB under both protection modes, the paired median changes in server CPU, server cycles, rate and p99 stayed within the corresponding identical-launch spread. At 4 KiB, client CPU fell by 2.64 µs/read unprotected and rose by 1.06 µs/read with OSCORE. The paired spreads for those two client measurements were 1.06 and 0.00 µs/read. This comparison establishes a 4 KiB reduction in registered memory. The original-server ratios above were measured with the preceding port executable.

The packed executable completed 2,048 additional functional reads over IPv4 and IPv6. Each family passed empty, exact-size and oversized datagrams, slot reuse, teardown with pending receives, and the five burst widths through 16 peers. Unacknowledged responses retransmitted after 2.948 s on IPv4 and 2.864 s on IPv6. Their ACKs retired both retransmissions. [Functional results and raw window hashes](WINDOWS-RIO-PACKED-ADDRESS-20261204.json.gz)

## Receiving several completions in one call

A trial let the Windows receive queue return up to four completion records per call. The App still consumed datagrams in posted-slot order with the same 16 registered receives and 28 KiB of registered memory. In a separate socket probe, each family received 32 bursts of 16 numbered packets. The one-record implementation collected its 512 packets one at a time. The trial collected four on 128 calls and served the other 384 reads from completions it already held. Every payload, source endpoint and position matched on IPv4 and IPv6. The send queue still collected one completion at a time. [Source change, burst probe and functional checks](WINDOWS-RIO-RECEIVE-BURSTS-20261204.json.gz)

The App trial completed 1,130,400 single-peer reads across six orders of the two binaries and an identical control. For unprotected 64 B, server CPU increased by 1.95 µs/read against a 1.63 µs identical-launch spread. In five of six orders it exceeded both controls. At unprotected 4 KiB the paired throughput fell by 77 reads/s against a 64 reads/s spread. With three independent client sockets, both security modes reached three simultaneous Calls and completed another 648,000 reads at capacity. The unprotected and established OSCORE paired server CPU changes were 0.00 and +0.65 µs/read against spreads of 0.87 and 1.30 µs/read. Grouping the three starts at 800 aggregate reads/s added 86,400 verified reads, nine missed pacing periods and zero dropped starts. Server CPU and cycles in both grouped workloads stayed within their identical-launch spreads. The one-record implementation remains the reference. [Per-client completion counts and paired CPU, cycles, latency and throughput](WINDOWS-RIO-RECEIVE-BURSTS-20261204.json.gz)

## Three simultaneous clients on the packed prototype

Three independent UDP sockets issued 64-byte reads to the same server. Every window reached three outstanding Calls and every client completed reads. The original Tokio executable ran twice and the 28 KiB completion-port prototype once in each of six orders. At capacity the verifier completed 648,000 reads. At 800 aggregate reads/s it started each group of three together. The longer paced cohort completed 864,000 reads across 36 windows, with 65 missed pacing periods and zero dropped starts. Every verified read exchanged two datagrams in each direction. The CPU ratio is the median of the six within-order ratios against the named original launch. CPU and latency columns show the separate endpoint medians. [Binary identities, wire gates, CPU splits and per-client counts](WINDOWS-RIO-THREE-PEERS-20261204.json.gz)

| 64 B workload | Original / prototype server CPU (µs/read) | Prototype / original | Rounds at or below 50% | Original / prototype client CPU (µs/read) | Original / prototype p99 (µs) |
| --- | ---: | ---: | ---: | ---: | ---: |
| Unprotected, capacity | 17.36 / 12.59 | 76.1% | 0/6 | 17.36 / 13.89 | 61.65 / 48.25 |
| Established OSCORE, capacity | 18.23 / 13.45 | 73.8% | 0/6 | 18.23 / 14.76 | 66.45 / 52.00 |
| Unprotected, 800/s | 42.97 / 27.99 | 60.2% | 2/6 | 46.88 / 37.11 | 163.10 / 90.90 |
| Established OSCORE, 800/s | 52.73 / 28.97 | 54.7% | 1/6 | 57.62 / 43.95 | 186.95 / 99.25 |

At capacity, throughput rose from 57,767 to 73,248 reads/s unprotected and from 53,716 to 67,521 with OSCORE. Both capacity workloads still needed a further 4.34 µs/read at the paired median to reach half the corresponding original server CPU. Kernel time alone fell at or below that budget in 11 of 12 pairs.

The first paced comparison used 2,400 reads per window. One original launch in each security mode recorded zero charged server CPU, leaving five defined ratios. Increasing the window to 24,000 reads reduced the cost of one accounting tick from 6.51 to 0.65 µs/read and yielded six defined ratios in both modes. Against the mean of the two originals, long-window CPU ratios were 67.2% unprotected and 53.8% with OSCORE. The unprotected paired saving of 16.28 µs/read was within the 22.14 µs/read spread between identical original launches. Under OSCORE the saving was 25.72 µs/read against a spread of 5.86 µs/read. Server cycles were 60.5% and 60.9% of original at the two paced medians. [Short and long windows and both denominator choices](WINDOWS-RIO-THREE-PEERS-20261204.json.gz)

An independent socket test also tried ordinary Winsock `sendto` after creating the registered request queue on that socket. The installed provider returned error 10038 at 0, 64 and 1,472 bytes on both IPv4 and IPv6. The `RIOSendEx` control delivered the expected payload from the bound port in both families. [Probe source and results](WINDOWS-RIO-THREE-PEERS-20261204.json.gz)

Counting completions inside a separate build of the full App distinguished the send and receive costs. In eight fresh processes, all 32,768 sampled sends completed on the first dequeue. At one peer, just 7–22 of the first 4,096 receives per workload were already ready. At three peers and 64 B, 3,098 were ready immediately unprotected and 3,172 with OSCORE. At two peers and 4 KiB the counts were 2,991 and 3,290. The sample includes startup and warmup. Each run completed 2,400 measured reads. These counts identify which queues waited. They provide no duration for the waits or the protocol work. [Counter patch, checks and per-process counts](WINDOWS-RIO-THREE-PEERS-20261204.json.gz)

## Arming the receive notification before dispatch

The completion counts suggested that a single client could benefit if the server asked for its next receive notification while processing the current datagram. A trial called `RIONotify` after reposting the consumed slot when no notification was outstanding and the next slot had no retained completion. The normal receive wait retried a failed speculative registration. The send queue kept its existing completion path. Event and completion-port modes passed IPv4 and IPv6 timeout, burst, oversize recovery and teardown checks with the early registration both enabled and disabled. [Winsock notification semantics](https://learn.microsoft.com/en-us/windows/win32/api/mswsock/nc-mswsock-lpfn_rionotify) · [Source patch and functional output](WINDOWS-RIO-EARLY-RECEIVE-20261204.json.gz)

The full App served 1,512,000 verified 64 B capacity reads across 72 windows, with 3,024,000 datagrams in each direction. One executable ran all three arms in each order. The early mode and two ordinary launches shared the completion-port adapter, 16 posted receives, 28 KiB of registration and 64 KiB socket buffers. Each pair below gives the median change from the two ordinary launches followed by the median difference between those identical launches. Positive CPU and p99 changes mean more time per read. [Window hashes, both roles, full wire checks and six orders](WINDOWS-RIO-EARLY-RECEIVE-20261204.json.gz)

| Capacity workload | Server CPU change / spread (µs/read) | Server cycles change / spread | Throughput change / spread (reads/s) | p99 change / spread (µs) |
| --- | ---: | ---: | ---: | ---: |
| One peer, unprotected | −0.16 / 1.30 | −218 / 1,266 | −643 / 697 | +0.03 / 6.45 |
| One peer, established OSCORE | +0.16 / 2.60 | +1,149 / 669 | −1,336 / 541 | +1.62 / 3.95 |
| Three peers, unprotected | +1.52 / 0.87 | +4,465 / 1,100 | −187 / 1,094 | +3.75 / 4.75 |
| Three peers, established OSCORE | −0.43 / 0.87 | +4,814 / 475 | −900 / 951 | +5.70 / 1.70 |

With three clients, early registration used more server cycles than both ordinary launches in all six orders under each security mode. With one client the unprotected CPU saving stayed inside identical-launch variation, and protected throughput fell. The reference prototype continues to request notification after finding an empty completion queue.

## Rebuilding the 28 KiB prototype

The source bundle gives both starting revisions and the unified patch for the native validation fixture. On Windows, check out validation at `572a43f`, then check out Coaptic at `36e3b41` under its `coaptic/` directory. Use LF checkouts for applying the patch. From the validation root, extract the patch and build the native server as follows. [Validation source](https://github.com/jeffglousher/coaptic-validation/tree/572a43fbc740eeda560393802af9643bdb6c219d) · [Core source](https://github.com/jeffglousher/coaptic/tree/36e3b41890534937e63198c6370339506299a9fe) · [Patch and input hashes](WINDOWS-RIO-PACKED-SOURCE-20261204.json.gz)

```powershell
# $bundle is the path to WINDOWS-RIO-PACKED-SOURCE-20261204.json.gz
python -c "import gzip,json,pathlib,sys; pathlib.Path('packed.patch').write_bytes(json.load(gzip.open(sys.argv[1]))['source_patch'].encode())" $bundle
git -c core.autocrlf=false apply --whitespace=nowarn packed.patch
$env:CARGO_PROFILE_RELEASE_DEBUG = '1'
$env:CARGO_INCREMENTAL = '0'
cargo build --locked --release --manifest-path tools/benchmark/native/Cargo.toml --bin bench-rust-server
```

Run the built executable with `--rio-loopback-check` once with `COAPTIC_RIO_IOCP` unset and once with it set to `1` to check both event and completion-port notifications. For byte-for-byte source verification, each manifest entry identifies the base Git blob when present, the measured SHA-256 and the line endings after applying the patch. For mixed files, `crlf_lines` numbers lines from zero.

A fresh reconstruction from the two Git trees matched all 509 inputs (9,462,067 source bytes). Rust 1.99.1 rebuilt the library and the server. Both notification modes passed IPv4 and IPv6 loopback checks for timeout, a queued burst, zero-length and maximum-size datagrams, oversize recovery and closing with outstanding receives. The rebuilt executable starts with SHA-256 `3e3e1d2a`. The timed three-client executable starts with `1e17c400`. [Build identities and both check outputs](WINDOWS-RIO-PACKED-SOURCE-20261204.json.gz)
