# Windows read capacity and CPU target

The static Block2 release completed more verified reads per second than stock libcoap in all four capacity workloads. For unprotected 4 KiB bodies, Coaptic completed 9,291 reads/s against C's 8,512 while using 8.7% more server CPU and 8.3% more server cycles per read. Both costs were higher in all four rounds. In those capacity windows the release used 91.7–97.1% of the original server's CPU per read. The target is 50%. Longer windows at 800/s missed the target at both body sizes in both security modes.

The four arms were the static Block2 server released in #841, previous Coaptic at `23e5084`, original Coaptic at `b8f44fa`, and stock libcoap. Each used the same verifier, security mode and response exchange. The 128 profiler-off windows completed 1,158,400 verified reads, with 4,198,400 datagrams in each direction, 33 missed pacing periods and zero dropped starts. For a 64 B response, each peer sends two datagrams. For a 4 KiB response each sends eight. [Per-window server and client measurements, wire checks and binary identities](WINDOWS-READ-TARGET-20261204.json.gz)

The full-App Registered I/O prototype was separately compared with the same original at capacity and 800 reads/s. Both OSCORE paced medians reached 50% or less. All four capacity medians remained above the target. [Dedicated-thread transport and matched results](WINDOWS-RIO-APP-20261204.md)

## Integrated App at capacity

At `36e3b41` the Windows App used 89.2% to 97.7% of the historical original's charged server CPU per verified read. The 50% target was missed in all 16 pairs. Each workload had four balanced rounds with the current server, two launches of original `b8f44fa`, and stock libcoap. The client verified 1,004,800 reads and 3,430,400 datagrams in each direction. Before and after the run, separate wire checks verified the empty ACK, separate confirmable response and final ACK for each block on all three servers. The stock protected server's Echo exchange occurred during bootstrap, before timing.

| Body and security | Server CPU µs/read, current / original | Paired current / original | Server CPU µs/read, libcoap | Client CPU µs/read, current / libcoap | Reads/s, current / libcoap |
|---|---:|---:|---:|---:|---:|
| 64 B unprotected | 23.76 / 25.39 | 92.40% | 23.11 | 23.76 / 29.30 | 42,084 / 34,342 |
| 4 KiB unprotected | 96.07 / 107.69 | 89.22% | 92.91 | 96.07 / 114.02 | 10,482 / 8,709 |
| 64 B OSCORE | 27.02 / 27.67 | 97.65% | 49.48 | 27.34 / 57.94 | 36,798 / 17,198 |
| 4 KiB OSCORE | 119.30 / 122.47 | 96.69% | 226.98 | 119.30 / 249.16 | 8,374 / 4,010 |

The protected App used less server CPU than libcoap in all eight pairs. The unprotected 4 KiB server difference was +2.11 µs/read in the median pair, with two rounds favoring each implementation. The frozen client used less CPU with Coaptic in every pair. Coaptic's server working set was higher in all 16 pairs. These are same-run comparisons at capacity. The longer paced studies below used the earlier static Block2 release. [Binary identities, wire checks and per-window CPU, throughput, latency and working set](WINDOWS-MAIN-CAPACITY-20261204.json.gz)

## Reading the comparison

The first two numeric columns show the Coaptic and C endpoint medians from four matched rounds. Throughput counts whole verified bodies per second. CPU is user plus kernel microseconds charged to the server per complete read. At 800/s, both servers met the offered load. The last column is the median of the four within-round Coaptic/original CPU ratios. A value of 50% or less would meet the historical target. The half-original column expresses the budget in microseconds. Ratios of separately rounded medians can differ from the paired ratios.

| Body, security and load | Reads/s Coaptic / C | Server CPU µs Coaptic / C | Paired CPU vs C | Half original CPU µs | Coaptic CPU as % of original |
|---|---:|---:|---:|---:|---:|
| 64 B unprotected · capacity | 38,758 / 31,680 | 25.4 / 27.0 | -4.8% | 13.8 | 91.7% |
| 4 KiB unprotected · capacity | 9,291 / 8,512 | 106.6 / 98.2 | +8.7% | 54.9 | 97.1% |
| 64 B OSCORE · capacity | 36,273 / 15,953 | 27.0 / 57.3 | -52.7% | 14.6 | 92.2% |
| 4 KiB OSCORE · capacity | 8,299 / 3,726 | 117.2 / 240.7 | -50.4% | 63.3 | 91.8% |
| 64 B unprotected · 800/s | 800 / 800 | 48.8 / 48.8 | -0.9% | 29.3 | 89.6% |
| 4 KiB unprotected · 800/s | 800 / 800 | 113.9 / 146.5 | -8.3% | 107.4 | 53.3% |
| 64 B OSCORE · 800/s | 800 / 800 | 87.9 / 91.1 | -9.4% | 22.8 | 207.8% |
| 4 KiB OSCORE · 800/s | 800 / 800 | 192.1 / 286.5 | -30.3% | 87.9 | 119.5% |

Windows charges process CPU in coarse intervals. At 800/s one unprotected 64 B Coaptic window registered zero charged CPU and 211,191 server cycles per read. The four unprotected 4 KiB paced CPU ratios were 27%, 169%, 58% and 49% of original, while cycles fell in every round with a paired median reduction of 10.6%. In the 64 B OSCORE paced cell, charged CPU increased by 107.8% and cycles fell by 4.6%. The table preserves those readings. Longer matched runs for each body size follow. [Isolated static change and six-order repeats](STATIC-SEPARATE-WINDOWS-20261204.md)

## Small reads at 800/s over longer windows

Each window lasted 34 seconds and verified 27,200 separate confirmable reads, with 32 warmups. The same original Coaptic server ran twice per round. The candidate was the frozen static Block2 release. All six possible orders ran for each security mode. The 36 windows verified 979,200 reads with 1,958,400 measured datagrams in each direction, 153 late pacing periods and zero dropped starts. The first unprotected trio was repeated in full to exclude a possible compiler overlap. Each accepted process stayed below the fixture's outbound datagram ceiling. [Counters, binary identities, ordering and pre/post wire checks](WINDOWS-64-PACED-LONG-20261204.json.gz)

| 64 B at 800/s | Original / released / identical original, server µs/read | Half original, µs/read | Released / original CPU | Released / original cycles | Rounds at or below 50% CPU |
|---|---:|---:|---:|---:|---:|
| Unprotected | 79.56 / 90.19 / 74.68 | 39.78 | 116.27% | 95.35% | 0/6 |
| Established OSCORE | 84.44 / 83.58 / 89.04 | 42.22 | 89.50% | 95.77% | 1/6 |

The three server times are medians across launches of each arm. The ratios pair the released and original servers within each round. Lower is better for both CPU and cycles. Using the mean of the two original launches as the denominator gives 122.47% of original CPU unprotected and 91.98% with OSCORE. The two identical launches themselves differed by 32.47% and 9.33% of their mean, respectively. The corresponding cycle spreads were 0.52% and 0.55%. Longer windows reduced a single Windows accounting tick to 0.574 µs/read. They show a roughly 4–5% cycle reduction and a substantial remaining CPU gap to the 50% target in both cells.

## Four-block reads at 800/s over longer windows

The frozen verifier accepts 7,467 measured reads per window at this size. Four
1,024-byte blocks require eight datagrams per direction per read. With 32 warmups
and one bootstrap, each process used its full 60,000-send allowance. Each mode
ran all six orders of the release and the two identical original launches twice.
Across 72 windows the client verified 537,624 reads and 4,300,992 datagrams per
direction, with 118 missed pacing periods and zero dropped starts or failed reads.
The observed 15.625 ms CPU charge interval represents 2.093 µs per verified read.

| 4 KiB at 800/s | Original / released / identical original, server µs/read | Released CPU / original | Released CPU / mean original | Released cycles / mean original | Rounds at half the mean original CPU |
|---|---:|---:|---:|---:|---:|
| Unprotected | 197.75 / 157.99 / 201.93 | 85.76% | 82.60% | 94.63% | 0/12 |
| Established OSCORE | 231.23 / 205.07 / 237.50 | 81.22% | 81.30% | 94.34% | 0/12 |

Ratios are medians of within-round ratios. The original launches differed by a
median 28.25 µs/read unprotected and 29.30 µs/read under OSCORE. The two six-order
OSCORE brackets measured 76.63% and 102.82% of mean original CPU. Excluding the
two complete triples where a process missed more than 0.1% of pacing periods
gives 77.78% and zero passes in ten rounds. The primary result includes all
windows. Client CPU was 86.21% and 80.34% of the mean original launches in
unprotected and OSCORE runs. [Window counters, wire checks, orders and executable identities](WINDOWS-4096-PACED-CAP-20261204.json.gz)

## How long the reported read rates can run

Each capacity window measures a fresh process over a finite number of reads. In a separate logical-clock test, a public App completed a GET and immediately received a valid piggybacked 2.05 response for each operation. It finished 65,536 requests and then returned `IdentityError::MessageIdExhausted`. At 100 requests/s the first refusal came at 655.360 seconds and the next successful GET at 902.350 seconds. At 800/s those times were 81.920 and 328.918 seconds. One peer and four alternating peers produced identical results. This is a limit on sustained use of the shared allocator. The finite-window reads/s still measure the work completed inside each window. [Logical-clock observations and measured source](MESSAGE-ID-LIFETIME-20261204.json.gz)

Coaptic uses one 16-bit Message ID sequence and waits a full exchange lifetime after its last allocation before wrapping. RFC 7252 requires a reuse interval for communication with the same endpoint and allows multiple counters. The protocol therefore permits implementations that sustain more exchanges across independent peers. A replacement also has to preserve identity through delayed sends and retransmissions. [RFC 7252 §4.4](https://www.rfc-editor.org/rfc/rfc7252.html#section-4.4)

## Unprotected 4 KiB capacity under closer measurement

A second experiment bracketed worker-state and stack sampling with uninstrumented windows on the same frozen Windows binaries. Across 48 windows, the client verified 355,200 reads. Observer-off median server CPU was 101.35 µs/read for Coaptic and 95.02 for C. Pairing the two servers within each bracket put C 3.70 µs lower in total at the median, with C higher in three of eight brackets. The separate median differences were 13.20 µs less kernel CPU and 6.33 µs more user CPU for C. The kernel difference varied from about 5 µs in the stack-sampling brackets to 20 µs in the worker-state brackets. The same client used 101.35 µs/read with Coaptic and 116.13 with C across the observer-off windows.

Both servers received two datagrams and sent two datagrams per block. An independent wire driver verified another 8,192 reads and timed the four block exchanges. Median within-round request-to-response differences favored C by 0.45–0.90 µs across the four block positions. C was slower at all four positions in one round. Empty-ACK-to-response median differences were at most 0.05 µs. These wall times include client scheduling and loopback delivery. The cost of individual kernel operations remains unresolved. [Windows CPU brackets and individual block timings](WINDOWS-READ-TARGET-20261204.json.gz)

### Socket operations per verified read

Thirty-six additional windows completed 266,400 unprotected 4 KiB reads across the frozen executables and builds with diagnostic counters disabled or enabled. Both servers sent eight datagrams and received eight successfully per read. Coaptic also made 4.23 unsuccessful receive calls per read while checking socket readiness. The C server called `select` eight times, received a ready result each time and recorded zero unsuccessful receives. Neither server had a send return WouldBlock.

Coaptic's Windows I/O driver submitted 7.85 readiness requests, cancelled 0.25 and collected 7.85 completions per read. It entered the completion-port wait 8.10 times, including nonblocking polls. Both diagnostic sockets reported 65,536-byte receive and send buffers. Enabling counters added 4,458 paired median server cycles/read for Rust and moved C by −295. The extra receive attempts identify work to investigate. Their CPU duration remains unmeasured, and the Rust adapter relies on a WouldBlock result to clear stale readiness. [Socket counts, effective options, wire checks and counter overhead](WINDOWS-READ-TARGET-20261204.json.gz)

### What happened when the extra receives were eliminated

A separate Windows experiment used the same synchronous Coaptic App in one executable with two receive adapters. Both ran the unprotected 4 KiB separate-response exchange with one worker per role, identical socket buffers and identical packet and body capacities. Mio 1.2.4 waited for readability. The second adapter posted one overlapped `WSARecvFrom` and collected its terminal completion from a private I/O completion port. Each adapter copied the received datagram once into the App. The completion adapter owned one 1,648-byte receive operation including its packet buffer.

Across 12 balanced triples, the client verified 432,000 timed reads. The two Mio launches made 4.18 and 4.19 unsuccessful receives per complete read including warmups. The completion adapter eliminated those attempts. It completed all 1,155,072 accepted receive operations. Its median capacity was 8,555 reads/s, compared with 9,356 and 9,135 for the two Mio launches. Within-round throughput fell 7.90% and 5.21%, respectively. Combined client and server cycles rose 2.48% and 1.28%. The experiment leaves the existing adapter in place. It covers a synchronous single-socket loopback server. The earlier eight-workload scorecard used Tokio. [Per-window throughput, CPU, wire verification and receive ownership](WINDOWS-RECEIVE-CONTROL-20261204.json.gz)

A second control measured the four-byte Windows randomness draw used for the initial retransmission timeout. The matched Rust server uses `getrandom` with `ProcessPrng`. Across 48 million real draws and two controls, each draw cost about 23.44 ns of additional process CPU. Four successful draws, one per response block, cost about 0.094 µs, or roughly 2.5% of the 3.70 µs paired server difference in the observer-off comparison. The C draw cost remains unmeasured. [Provider, control overhead and per-window measurements](WINDOWS-RECEIVE-CONTROL-20261204.json.gz)

### Cost of the same Tokio exchange with a fixed responder

At unprotected capacity, a single-peer responder using the same current-thread Tokio runtime and UDP adapter charged **22.14 µs per 64 B read and 88.68 µs per 4 KiB read**. The historical half-CPU budgets are 13.8 and 54.9 µs. Even the responder's measured kernel time, 15.95 and 71.79 µs/read, exceeded those budgets. Removing the general App work alone did not reach either target in this control.

The responder kept one pending response, patched the Message ID and token into pre-encoded replies, and required the final ACK before advancing. It omitted general routing, retry, duplicate handling, admission and security. The frozen verifier ran the same separate-CON exchange. Independent checks compared the complete response bytes after normalizing the variable Message IDs and tokens. Across six permutations per size and load, 72 windows completed 795,600 reads and 3,081,600 datagrams in each direction. There were 22 missed pacing periods and zero dropped starts.

At capacity, paired differences from the mean of two identical full-App launches were −1.79 µs/read at 64 B and −9.50 µs/read at 4 KiB, against respective identical-launch spreads of 0.98 and 2.11 µs. At 800 reads/s, the fixed responder used fewer server cycles than both full-App launches in all six orders for both sizes. The 4 KiB paired CPU change of −13.43 µs/read lay within the 23.19 µs spread. Changing the responder can change wake and send timing. These results describe this unprotected Tokio implementation. [Source identities, wire checks and per-process windows](WINDOWS-SOCKET-FLOOR-20261204.json.gz)

### Blocking Winsock on the same fixed responder

One Windows executable served the same unprotected, single-peer exchange using either the Tokio socket or a blocking UDP socket on the sole runtime task. Both paths yielded after 32 receives. The blocking receive had a two-second timeout. The same polling client verified 795,600 reads across 72 timed windows, with 3,081,600 datagrams in each direction. All 40 missed pacing periods occurred at 800 reads/s. Every offered read completed. This fixture exercises neither production wakeups nor protocol retransmissions. [Socket implementations, wire comparisons and per-process measurements](WINDOWS-BLOCKING-FLOOR-20261204.json.gz)

At 64 B capacity, blocking reduced median server CPU to 16.28 µs/read from 21.81 and 22.14 in the two Tokio launches. The client rose to 24.74 µs/read from 21.81 and 22.14, and throughput fell to 40,239 reads/s from 45,888 and 45,095. At 4 KiB, server CPU fell to 65.46 µs/read from 86.57 in both controls. Client CPU rose to 97.13 from 86.57, and throughput fell to 10,245 reads/s from 11,515 and 11,520. At both sizes server CPU fell and client CPU rose in every paired round. Even the fixed blocking responder exceeded the historical capacity targets of 13.8 and 54.9 µs/read in all six rounds.

At 800 reads/s, combined client and server cycles fell in every paired round for both sizes. The median paired change in combined charged CPU at 4 KiB was **+9.16 µs/read**, against **43.95 µs/read** of variation between identical Tokio launches. Lower server cycles alone would overstate the benefit to the complete exchange. The production adapter remains Tokio.

### Registered I/O on the fixed responder

Windows Registered I/O (RIO) reduced the CPU charged to the server and to both peers combined at capacity. The same executable served one unprotected loopback client using RIO or Tokio. The frozen client verified 795,600 complete reads and 3,081,600 datagrams in each direction across 72 timed windows. Wire checks before and after each cohort verified the empty ACK, separate CON response, final ACK and representation. The responder used pre-encoded data. The full App still has to perform routing, admission, retransmission and, in the protected workloads, OSCORE.

At 64 B, RIO charged 11.39 µs/read to the server, versus 21.81 and 21.48 for the two Tokio launches. At 4 KiB the figures were 49.62, 84.46 and 85.52 µs/read. RIO met the historical 13.83 and 54.90 µs server budgets in six of six small-read rounds and four of six large-read rounds. Combined CPU fell by 10.09 and 33.26 µs/read in the median paired round. Client CPU rose by 0.65 and 2.64 µs/read, throughput fell by 1,709 and 416 reads/s, and p99 latency rose by 5.88 and 15.18 µs.

At 800 reads/s the small-read server CPU change was −19.53 µs/read, within 32.96 µs of variation between identical Tokio launches. At 4 KiB it was −91.55 µs/read against 48.83 µs of variation. RIO lowered p99 in every paced round at both sizes. All offered reads completed and 30 paced starts missed a period.

RIO registered 8,192 bytes for two posted receives and one send. Both transports reported 65,536-byte socket buffers. The two posted receives bound how much ingress this fixture can accept while busy. Socket buffer settings alone do not establish equal burst capacity. A complete service comparison needs the App's idle deadline wake, retransmission, concurrent peers, protected reads and queue behavior. [Source identities, registered storage, wire checks and per-process measurements](WINDOWS-RIO-FLOOR-20261204.json.gz)

## Skipping a repeated RX endpoint write

A core trial against `ab75508` skipped the dispatch-time endpoint write when the occupied RX slot already contained the selected association. Initial UDP receipt still stored the physical endpoint. Resolution of a different managed association still wrote its routed endpoint. The original server, modified server and byte-identical original repeat used the same Tokio adapter, verifier, handler and pool sizes.

Across six orders per workload the client completed all 1,130,400 reads and exchanged 3,859,200 datagrams in each direction. For unprotected 64 B and 4 KiB, paired server CPU changes were 0.00 and −1.06 µs/read against 0.33 and 1.06 µs/read between identical launches. For OSCORE they were 0.00 and +1.06 µs/read against 0.65 and 0.00 µs/read. Protected server cycles increased by 2,305 and 6,771 per read against 1,658 and 6,059 cycles of variation. The production dispatch keeps its existing endpoint writes. [Patch, fresh builds, both roles and wire checks](WINDOWS-RX-ROUTE-20261204.json.gz)
