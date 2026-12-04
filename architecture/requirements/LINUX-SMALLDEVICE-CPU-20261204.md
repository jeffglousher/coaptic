# Linux SmallDevice CPU at 1,000 reads per second

The fixed SmallDevice server used 11.42 µs of CPU per verified unprotected read and 12.58 µs with established OSCORE. The respective original costs were 12.50 and 14.25 µs. Both comparisons passed the declared rate, pacing, CPU resolution and latency checks. Both exceed half the original CPU. [Run and full artifact](https://github.com/jeffglousher/coaptic-validation/actions/runs/47306945544)

| Per verified 32-byte read | Original server µs | Current server µs | Current / original | Original / current client µs | Original / current pooled p99 µs |
| --- | ---: | ---: | ---: | ---: | ---: |
| Unprotected | 12.50 | 11.42 | 91.3% | 32.00 / 31.50 | 34.75 / 34.07 |
| Established OSCORE | 14.25 | 12.58 | 88.3% | 35.42 / 34.92 | 38.37 / 44.14 |

Each arm completed 120,000 reads per security mode. CPU is pooled process user plus system time divided by the verified count. The offered load was 1,000 confirmable reads/s, one in flight. Each operation exchanged one datagram each way. The sixteen 30-second windows completed 480,000 measured operations plus 320 warmups. There were 36 missed pacing periods and zero dropped starts. The least server time in any window was 34 ticks at 100 Hz. All within-pair and pooled median changes stayed within +2 µs, and all p99 changes stayed within +10 µs.

The original `b8f44fa` and current `1eb2095` used the ordinary Mio server, the same original-built client and the same fixed resource capacities. Each had two 1,152-byte slots per direction, four duplicate entries, two Observe entries, one Call, zero deferred entries, one association and no block bodies. The four-vCPU Azure Linux worker ran on an Intel Xeon Platinum 8573C. These costs apply to the Linux process using the SmallDevice profile. Physical board CPU remains open.

The archived validation fixture `78630ac` supports the two historical lock inputs. An earlier dispatch on the newer validation fixture stopped at lock selection before timing. The numeric receipt includes the four verified binary hashes, compiler and lock identities, every window's CPU charge, client latency guard results and the SHA-256 of the hosted zip. The comparison retains the original acceptance limits. [Earlier dispatch](https://github.com/jeffglousher/coaptic-validation/actions/runs/47305668416) · [Numeric receipt](LINUX-SMALLDEVICE-CPU-20261204.json.gz)

## Scheduling comparison on allocated HostControl

At 1,000 confirmable 64-byte reads/s, a blocking UDP receive on the dedicated server thread reduced unprotected server CPU from 14.08 to 12.42 µs per verified read, or 11.8%, against Mio on the same core revision `1eb2095`. Client CPU fell from 32.00 to 30.83 µs/read. All four latency pairs passed. Under established OSCORE, the fourth pair missed both latency limits, with p50 increasing by 3.195 µs and p99 by 14.922 µs. The permitted increases were 2 and 10 µs. The protected CPU comparison remains unqualified. [Verified per-window costs and latency checks](LINUX-HOST-SOCKET-20261204.json.gz)

The two socket modes used four 1,472-byte datagram slots in each direction, eight duplicate entries, four Observe entries, four Calls, and one receive and two transmit body slots of 1 KiB each. Both exchanged one datagram each way per read. Inline App size including the adapter was 13,376 bytes for Mio and 13,432 for the blocking socket. All 480,000 measured reads completed, with 29 missed pacing periods and zero dropped starts. The fixed SmallDevice comparison above continues to use Mio for both historical revisions. [Hosted run and original artifacts](https://github.com/jeffglousher/coaptic-validation/actions/runs/47317096913)
