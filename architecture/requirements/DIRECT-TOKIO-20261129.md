# Direct Tokio UDP receive

A caller on Windows or Linux can choose `Udp::direct(socket)`. Tokio still owns readiness registration. The kernel writes accepted datagrams directly into the App's existing RX slot. On Linux MSG_TRUNC reports the original size, even when the destination is shorter. Winsock reports WSAEMSGSIZE. In either case an oversized datagram is consumed, the operation returns InvalidData and the App discards the slot contents. The portable buffered constructors remain available. The tests queue multiple packets before receiving, check exact and zero-byte capacities, and cancel a pending receive on IPv4 and IPv6.

Linux direct receive waits for readable data or a pending socket error. It yields before touching the buffer if the Tokio task has exhausted its cooperative budget. Native Linux regressions cover a connected UDP error followed by a valid datagram on the same socket, plus cancellation with a datagram already queued.

## Budget and trade-off

With 2,048-byte host datagram slots, the adapter removed the 2,049-byte scratch array and one userspace copy per accepted packet. Alignment makes the inline saving 2,056 bytes on each tested host. The Linux adapter shrank from 2,088 to 32 bytes and the Windows adapter from 2,096 to 40. The Linux server App including its adapter shrank from 15,232 to 13,176 bytes and the Windows App from 15,240 to 13,184. The separate future borrowing the App measured 11,840 bytes in all four builds. These sizes describe nested owners and should not be added together. The client remained fixed.

Profiler-off comparisons used four alternating pairs per operating system, body size, security mode and offered load. Each mode completed all verified reads including the separate-response ACKs. At capacity the Linux 64-byte unprotected median rose from 42,032 to 43,296 reads/s, while 4 KiB unprotected fell from 15,037 to 14,710 and p99 grew from 93 to 104 microseconds. At 4 KiB with established OSCORE the Linux median rose from 12,118 to 12,635. Host, security and request size affect the result.

In the first Windows 800/s, 4 KiB unprotected cohort the direct server used more CPU in all four pairs. Six longer, order-reversed pairs used 6,400 verified reads/window. Direct CPU was higher in three and lower in three. Median paired changes were -1.5% in server CPU, +0.3% in process cycles and +1.5% in p99 at the same throughput. The early CPU penalty did not repeat. The option earns a memory saving. There is no default transport change or general speed claim.

The [per-window results](DIRECT-TOKIO-20261129.json.gz) include server and client CPU, per-process RSS, separate inline budgets, p50, p99, verified rate and executable identities. The test fixture changed the server's receive constructor and reported its actual scratch size. It kept datagram capacities, traffic shape, security, server behavior and client binary fixed.

The Linux receipts identify the measured adapter source, which had SHA-256 `90dc6aed4d7124cc2c6b5bf3fcbcce8134f19b8a2ab468b4dd36efea4a5fa1c1`. Its receive implementation matched commit `f46d9b2`, which revised the rustdoc. These timings precede the subsequent Linux connected-socket error readiness fix. The Windows receipts identify the executable by hash.
