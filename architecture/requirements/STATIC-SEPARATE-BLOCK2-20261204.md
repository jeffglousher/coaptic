# Cost of serving an immutable representation in separate Block2 responses

A 128 KiB resource served in 1 KiB blocks previously copied 16 MiB into body slots during one read. Each of its 128 requests ran the handler, admitted the 128 KiB representation and copied all of it to serve one block. The new path admits the same slot with a reference to the handler's static bytes. On native Linux this saved about half a millisecond of server CPU per verified 128 KiB read. This result applies to immediate separate responses with immutable static backing.

## What each read did

The original for this experiment is `23e5084`. Only the static backing decision in `start_outgoing` differs between the two production arms. The fixed and allocated storage backends already support this backing. Each classic Block2 request still invokes the handler and independently selects its range. The handler can produce a different representation on its next invocation. Both servers send an empty ACK and a separate confirmable response. The client checks the payload and sends an empty ACK for the response. All four datagrams per block count. [Block2 response semantics](https://www.rfc-editor.org/rfc/rfc7959#section-2.4)

Each arm has the same number of slots and the same byte ceiling at a given size. Admission can refuse a full pool or an oversized representation. A separate response retains its encoded datagram for retransmission. Observe and deferred owners retain their previous snapshot behavior. Inline and non-static borrowed bodies use their existing backing. The regression test exercises full-pool refusal, retry with a 976-byte final slice, duplicate replay, identical CON retransmission and release on ACK. [Regression test](../../src/app/tests.rs)

With the default fixed profile, a static representation one byte over its 4,096-byte limit returned `Overflow` even with free slots. The client received the original four-byte empty ACK. The same server then exercised full-pool refusal and served the later request after releasing the occupied slots. On the isolated static change, 1,748 all-feature tests and 1,075 no-default-feature tests passed, with one ignored in each run. Formatting and strict all-targets Clippy passed in both feature configurations.

## Linux UDP at capacity

One client verified every byte on a core separate from the server. Six rounds permuted the previous executable, a second launch of that same executable and the changed server. Both Rust servers use the same Tokio runtime and fixture. The 64-byte qualification used the frozen client. For 128 KiB, the common verifier's admission ceiling was extended from 64 KiB and the diagnostic accepted the two wire-verified sizes. All server executables were reused by hash. The 90 windows include the small protected tail-latency control, 83,160 verified reads and 4,095,360 datagrams in each direction. [Workload, binary identities, wire checks and per-window measurements](NATIVE-LINUX-STATIC-UDP-SCALING-20261204.json.gz)

Each pair of values goes from the two previous launches' within-round mean to the changed build. Each endpoint is a median across the six rounds. Process CPU is the operating system's charge to the named process in microseconds per verified read. The latency columns use microseconds and include waiting. RSS is in MiB.

| Body and security | Reads/s | Server process CPU | Client process CPU | p50 | p99 | Server RSS | Client RSS |
|---|---:|---:|---:|---:|---:|---:|---:|
| 32 KiB unprotected | 1,815 → 1,965 | 506 → 467 | 550 → 511 | 544 → 503 | 632 → 587 | 3.40 → 3.45 | 2.91 → 2.89 |
| 32 KiB OSCORE | 1,548 → 1,617 | 575 → 544 | 647 → 622 | 636 → 610 | 766 → 723 | 3.43 → 3.40 | 2.92 → 2.94 |
| 128 KiB unprotected | 388 → 481 | 2,429 → 1,905 | 2,571 → 2,071 | 2,561 → 2,037 | 2,865 → 2,386 | 3.83 → 3.79 | 3.22 → 3.21 |
| 128 KiB OSCORE | 333 → 386 | 2,738 → 2,238 | 3,012 → 2,571 | 2,961 → 2,476 | 3,633 → 3,343 | 3.83 → 3.84 | 3.19 → 3.24 |

At 128 KiB, the median within-round throughput gains were 93 and 56 reads/s, against 8 and 19 reads/s between identical launches. The candidate beat both launches in six of six unprotected rounds and five of six protected rounds. Fine-grained scheduled worker CPU fell 545 and 564 µs/read, with identical-launch spreads of 66 and 170 µs. The paired RSS changes stayed inside the repeat-run spread for both processes in all four workload cells.

## Stock libcoap on the same large reads

A separate cohort ran the changed server, a second launch of that executable and stock libcoap in all six orders. The same verifier completed 39,960 reads with 4,008,960 datagrams each way. Median capacity favored Coaptic in every large-body cell. Libcoap used less resident server memory in every round. The clearest throughput lead was 32 KiB OSCORE, where C was slower than both Coaptic launches in five of six rounds. At 128 KiB unprotected, the paired lead of 47 reads/s was inside the 62 reads/s difference between identical Coaptic launches. [Peer binaries, CPU for both roles, latency, memory and wire evidence](NATIVE-LINUX-STATIC-WIDE-PEER-20261204.json.gz)

| Body and security | Coaptic reads/s | C reads/s | Coaptic server RSS | C server RSS |
|---|---:|---:|---:|---:|
| 32 KiB unprotected | 1,663 | 1,535 | 3.47 MiB | 2.66 MiB |
| 32 KiB OSCORE | 1,583 | 1,345 | 3.44 MiB | 2.86 MiB |
| 128 KiB unprotected | 459 | 411 | 3.83 MiB | 2.76 MiB |
| 128 KiB OSCORE | 356 | 337 | 3.82 MiB | 2.89 MiB |

## Where the saving comes from

A separate release probe used a synchronous App, bounded allocated storage, a real handler and an in-memory transport. It checked the token, ETag, requested NUM, block length, more bit, payload contents, empty ACK order and TX release. Its elapsed time includes the verifier. Diagnostics ran in separate executables from timing. There were 144 windows and 139,392 verified reads, with six permutations per size in each build flavor. All active capacities match between arms at a given size. [Probe source, counters, timings and binary identities](NATIVE-LINUX-STATIC-SCALING-20261204.json.gz)

| Body | Blocks/read | Full-body snapshot bytes, previous → changed | Selected bytes staged per read in both arms | Median elapsed saving | Identical-run spread |
|---|---:|---:|---:|---:|---:|
| 4 KiB | 4 | 16 KiB → 0 | 4 KiB | 0.05 µs | 0.96 µs |
| 32 KiB | 32 | 1 MiB → 0 | 32 KiB | 15.95 µs | 3.14 µs |
| 128 KiB | 128 | 16 MiB → 0 | 128 KiB | 288.58 µs | 4.74 µs |
| 512 KiB | 512 | 256 MiB → 0 | 512 KiB | 5.32 ms | 0.109 ms |

The body-admission counter measures explicit snapshot copies. The issuing path reads the static payload without replacing its sidecar or requesting writable backing. The encoder still stages one selected range per datagram, and protected sends still encrypt it. The body pool reserves the complete configured storage in both builds.

A process-local Linux syscall meter bracketed each instrumented run with two unobserved runs. On 128 KiB unprotected reads, unobserved scheduled CPU went from 2.423 to 1.850 ms/read, and user CPU from 1.048 to 0.619 ms. With OSCORE the values were 2.600 to 2.174 ms and 1.167 to 0.810 ms. The instrumented server still sent exactly 256 datagrams per read in both builds. The wrappers raised candidate scheduled CPU from 1.850 to 2.166 ms unprotected and 2.174 to 2.684 ms protected. Wrapper elapsed times include blocking and cannot be subtracted from an unobserved CPU total. [Large-read process-local profile and overhead](NATIVE-LINUX-STATIC-UDP-PROFILE-20261204.json.gz)

## Ordinary workloads and the original goal

The eight-cell Linux comparison used the previous server, its identical repeat, the static candidate and stock libcoap `851533c3`. It verified 550,400 reads in 128 windows, including 2,483,200 datagrams in each direction. There were 508 late pacing periods and zero dropped starts. In this cohort the candidate had higher median capacity throughput than C for small unprotected reads and both 4 KiB reads. C was faster for small OSCORE reads and used less server RSS in every cell. The 4 KiB timing changes versus previous Coaptic were mixed. The initial 17.66 µs increase in small paced OSCORE p99 reversed in the six-order follow-up, moving −10.05 µs against 39.11 µs of identical-run spread. [Both processes' CPU, RSS, latency and throughput](NATIVE-LINUX-STATIC-20261204.json.gz)

For a paced small protected read the previous Rust server executed about 3.9 receive calls, including 1.9 would-block results, two sends and 2.6 epoll waits. C received twice and sent twice. About 1.2 ms/read elapsed inside the Rust epoll waits. The unobserved Rust server used 41.87 µs of scheduled CPU for the entire read. Enabling the wrappers raised that to 53.84 µs. Readiness misses participate in rearming edge-triggered I/O. Each OSCORE response and each empty ACK still requires a send on this workload. [Small-read profile, C control and measurement overhead](NATIVE-LINUX-READ-PROFILE-20261204.json.gz)

The original Windows halving target uses `b8f44fa`, the specified 64 B and 4 KiB bodies, and charged server CPU. Each security mode remains open. The last recorded Waveshare fixture served its large GET piggybacked. That physical result predates this change and does not exercise the separate-response path.

On Windows, the same 128 KiB change saved 671 microseconds of charged server CPU per unprotected read and 397 microseconds per protected read. Identical-run spreads were 122 and 183 microseconds. At 64 B and 4 KiB the four capacity CPU changes stayed within control variation. A longer 4 KiB paced OSCORE repeat cleared the initial CPU regression signal. [Windows endpoint and repeat results](STATIC-SEPARATE-WINDOWS-20261204.md)

The earlier 64 B OSCORE capacity cell favored C in three of four rounds. A further six balanced orders compared the same C and static Coaptic binaries with a second launch of the identical Coaptic executable. Over 450,000 verified reads, the median of the two Coaptic launches averaged within each round was 55,212 reads/s. The C window median was 50,021. The paired gain was 3,959 reads/s against a 1,420 reads/s identical-launch spread. C trailed both Coaptic launches in five of six orders. Coaptic used 1.45 µs less scheduled server CPU and 1.42 µs less scheduled client CPU in paired comparisons. C used 0.537 MiB less server RSS. [Small protected capacity repeat](NATIVE-LINUX-64B-OSCORE-CAPACITY-20261204.json.gz)

## Further qualified experiments

An additional trial passed a matching static slice directly to the encoder and removed the selected block's staging copy. A release App suite passed 339 tests, including slot identity and range bounds. At 4 KiB and 32 KiB, the isolated savings were 0.95 and 4.03 µs/read, against 0.59 and 0.81 µs of identical-run variation. At 128 KiB and 512 KiB the timing changes stayed within variation. The trial remains outside production. [Direct-range proof and isolated costs](NATIVE-LINUX-STATIC-DIRECT-RANGE-20261204.json.gz)

A full Windows App comparison then tested the same direct-range patch on
`9032e30` in six balanced orders per workload. At 4 KiB capacity the unprotected
server saved 1.58 µs/read and the established OSCORE server used 1.06 µs/read
more. Identical launches differed by 2.11 µs/read in both cells. The server cycle
and throughput differences also lay within that variation. The unprotected p99
was 19.42 µs lower at the paired median, with three of six orders below both
baseline launches. The 72 windows, including the 64 B controls, verified
1,130,400 reads and 3,859,200 datagrams per direction. The release retains its
existing staging path. [Windows complete-read measurements and wire checks](WINDOWS-DIRECT-RANGE-APP-20261204.json.gz)

Outlining Observe supersession cut the native Linux poll function from 50,673 to 44,411 bytes. Whole-executable text fell by only 528 bytes, and the two local frame reservations on the due-Observe path increased by 4,616 bytes in total. The release keeps the existing layout. These are compiled sizes. [Matched ELF and frame evidence](NATIVE-LINUX-COLD-OUTLINE-20261204.json.gz)

## ESP32-S3 compiled footprint

On the source-matched ESP32-S3 archives, the complete Constrained App stays at 28,752 bytes. The unprotected and protected progress futures stay at 8,648 and 8,672 bytes. The static change adds 100 bytes of archive text and 128 bytes of literals. Its `start_outgoing` frames grow by 16 bytes to 1,760 and 1,728 bytes in the two measured instantiations. The surrounding dispatch and progress frames keep their sizes. Archive sections and individual frame reservations do not measure final flash or task stack high-water use. CoAP, OTA and hostname checks were unsuccessful and Windows reported zero serial ports in both presence checks. [Target, symbols, sections, layouts and presence](ESP32S3-TAIL-STATIC-20261204.json.gz)
