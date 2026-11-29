# Direct Tokio UDP receive

A caller on Windows or Linux can choose `Udp::direct(socket)`. Tokio still owns readiness registration. The kernel writes accepted datagrams directly into the App's existing RX slot. On Linux MSG_TRUNC reports the original size, even when the destination is shorter. Winsock reports WSAEMSGSIZE. In either case an oversized datagram is consumed, the operation returns InvalidData and the App discards the slot contents. The portable buffered constructors remain available. The tests queue multiple packets before receiving, check exact and zero-byte capacities, and cancel a pending receive on IPv4 and IPv6.

Linux direct receive waits for readable data or a pending socket error. It yields before touching the buffer if the Tokio task has exhausted its cooperative budget. Native Linux regressions cover a connected UDP error followed by a valid datagram on the same socket, plus cancellation with a datagram already queued.

## Budget and trade-off

With 2,048-byte host datagram slots, the adapter removed the 2,049-byte scratch array and one userspace copy per accepted packet. Alignment makes the inline saving 2,056 bytes on each tested host. The Linux adapter shrank from 2,088 to 32 bytes and the Windows adapter from 2,096 to 40. The Linux server App including its adapter shrank from 15,232 to 13,176 bytes and the Windows App from 15,240 to 13,184. The separate future borrowing the App measured 11,840 bytes in all four builds. These sizes describe nested owners and should not be added together. The client remained fixed.

Profiler-off comparisons used four alternating pairs per operating system, body size, security mode and offered load. Each mode completed all verified reads including the separate-response ACKs. At capacity the Linux 64-byte unprotected median rose from 42,032 to 43,296 reads/s, while 4 KiB unprotected fell from 15,037 to 14,710 and p99 grew from 93 to 104 microseconds. At 4 KiB with established OSCORE the Linux median rose from 12,118 to 12,635. Host, security and request size affect the result.

In the first Windows 800/s, 4 KiB unprotected cohort the direct server used more CPU in all four pairs. Six longer, order-reversed pairs used 6,400 verified reads/window. Direct CPU was higher in three and lower in three. Median paired changes were -1.5% in server CPU, +0.3% in process cycles and +1.5% in p99 at the same throughput. The early CPU penalty did not repeat. The option earns a memory saving. There is no default transport change or general speed claim.

The [per-window results](DIRECT-TOKIO-20261129.json.gz) include server and client CPU, per-process RSS, separate inline budgets, p50, p99, verified rate and executable identities. The test fixture changed the server's receive constructor and reported its actual scratch size. It kept datagram capacities, traffic shape, security, server behavior and client binary fixed.

The Linux receipts identify the measured adapter source, which had SHA-256 `90dc6aed4d7124cc2c6b5bf3fcbcce8134f19b8a2ab468b4dd36efea4a5fa1c1`. Its receive implementation matched commit `f46d9b2`, which revised the rustdoc. These timings precede the subsequent Linux connected-socket error readiness fix. The Windows receipts identify the executable by hash.

## Corrected receive and Call handling on native Linux

Four alternating server pairs per workload compared the pre-review core and direct adapter at `c116098` with the final production changes at `b313e0d`. A single baseline client verified 371,200 complete representations across 64 windows. The separate-CON server used the same request handler, Tokio current-thread runtime, 4 RX and 4 TX datagrams of 1,472 bytes, 8 duplicate rows, 4 Observe rows, 1 RX body and 2 TX bodies in both arms. Body capacities rounded the requested representation up to a multiple of 1,024. The client kept one request in flight. This measures ordinary read traffic through both fixes. The cancellation and revocation tests exercise different paths.

Both builds sustained the offered 800 reads/s in every paced workload. At unpaced single-reader capacity, median paired throughput changed by -1.2% for 64-byte unprotected reads, +12.5% for 4 KiB unprotected, -1.4% for 64-byte OSCORE and +3.7% for 4 KiB OSCORE. Both 4 KiB workloads split two pairs in each direction. The final unprotected 64-byte p99 at 800/s was higher in all four pairs. The 4 KiB unprotected capacity p99 was lower in all four. These observations motivated identical-executable controls.

The final build produced these medians across four windows. CPU is process time per completed representation. RSS is the end-of-window resident set. The one-at-a-time unpaced rate includes client and server work.

| Security | Body | Load | Verified reads/s | Server CPU µs/read | Client CPU µs/read | p50 / p99 µs | Server RSS MiB | Client RSS MiB |
| --- | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| unprotected | 64 B | 800/s | 800 | 39.06 | 56.25 | 46.7 / 133.0 | 1.19 | 1.22 |
| unprotected | 64 B | unpaced | 49,397 | 16.67 | 19.17 | 19.2 / 30.9 | 1.21 | 1.23 |
| unprotected | 4,096 B | 800/s | 800 | 129.69 | 156.25 | 146.0 / 232.6 | 1.14 | 1.22 |
| unprotected | 4,096 B | unpaced | 12,125 | 69.79 | 81.25 | 73.8 / 126.0 | 1.18 | 1.24 |
| OSCORE | 64 B | 800/s | 800 | 40.62 | 57.81 | 49.8 / 102.5 | 1.23 | 1.23 |
| OSCORE | 64 B | unpaced | 32,728 | 25.83 | 30.00 | 29.4 / 46.6 | 1.21 | 1.22 |
| OSCORE | 4,096 B | 800/s | 800 | 145.31 | 181.25 | 173.7 / 260.8 | 1.24 | 1.21 |
| OSCORE | 4,096 B | unpaced | 8,833 | 98.96 | 113.54 | 105.2 / 182.1 | 1.18 | 1.22 |

The two follow-ups each rotated the baseline, the final server and the identical baseline executable through all six orders. In the longer small-unprotected control, the initial +26.7% paired paced p99 change reversed to -8.8%, and the initial -1.2% unpaced throughput change reversed to +1.0%. Running the identical executable twice produced a +1.0% paired unpaced throughput change. The initial slowdown did not repeat. The other control found zero median paired change in server CPU for paced 64-byte OSCORE and paced 4 KiB unprotected reads. The primary comparison and controls verified 860,800 reads in 136 windows, in addition to 371,200 reads with the intermediate implementation. These experiments establish correctness and component size improvements. They support no general speed claim for this patch.

The server App occupied 13,168 inline bytes and the fixed client App 14,640 throughout. The separate future driving the server measured 11,824 bytes before review, 11,832 after the first correction and 11,816 after shortening the upload borrow. Combining the corrected adapter with the pre-review core reproduced 11,824 bytes. The production Call changes account for the difference between these builds. The source uses a synchronous helper to release a terminal upload and clear its pacing timer while it holds the matching Call row. The helper returns the matching body slot when the send must continue. These are inline sizes for this musl build. Each process's RSS is recorded separately.

Both executables were release builds with debug information. The server and client ran on distinct physical cores of the same x86-64 Linux machine. CPU time includes process user and system time between the client's post-warmup and pre-report gates. Linux counts it in 10 ms ticks on this host. The receipts also give scheduled time from each process's threads at finer resolution. Process sampling can precede handling of the final ACK. In separate untimed checks a loopback relay verified both empty ACKs against the request and response MIDs for every block, and the client verified the representation. All timed windows checked the corresponding sent and received datagram totals.

[Window-level CPU, throughput, latency, memory, source identities and ACK checks](DIRECT-REVIEW-20261129.json.gz).
