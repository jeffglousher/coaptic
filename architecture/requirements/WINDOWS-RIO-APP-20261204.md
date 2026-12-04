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
