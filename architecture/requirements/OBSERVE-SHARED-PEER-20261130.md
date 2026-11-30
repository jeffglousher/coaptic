# One congestion check for subscriptions sharing a peer

At `27dad9b`, a Windows server with 32 pending Observe subscriptions on one physical peer chose its next wake in 513 ns, down from 3,812 ns. It returned the same deadline. Release builds with separate counters showed why this case benefits. During each wake decision the old code checked the same peer’s congestion 32 times. The change checks it once. The 87% reduction measures time inside `App::next_poll_at` for this workload.

## Which work disappeared

The server still checks each interest for pending work, a usable notification source and a conflicting deferred operation. The first eligible interest on a physical endpoint asks when that endpoint can send. Answering can require scanning the Observe and pending-CON tables. Each subsequent eligible interest on that same endpoint shares the answer until the loop reaches a different eligible peer. IPv6 scope and UDP port still distinguish peers. OSCORE associations on the same socket share the physical congestion limit. The comparison lives for one call and adds no persistent state to the App.

The change preserves early exit for a free peer, future NON hold deadlines and existing CON retry deadlines. A different eligible physical endpoint starts a new congestion check. Alternating two held peers still takes 32 checks for 32 subscriptions.

The C implementation stores the active confirmable-message count on the session. An observer points to that session, so libcoap can check the NSTART limit directly while walking the subscribers of a dirty resource. Its context also records whether any Observe work is pending. Coaptic derives congestion from its bounded tables and includes NON hold deadlines in the wake decision. The comparison here times the two Coaptic implementations. [libcoap subscriber and session check](https://github.com/obgm/libcoap/blob/851533c3cf63d16984d370ce39d586ecb3694971/src/coap_resource.c#L1136) · [libcoap pending-work check](https://github.com/obgm/libcoap/blob/851533c3cf63d16984d370ce39d586ecb3694971/src/coap_resource.c#L1423)

## Windows wake time

The Windows probe installed live interests, signalled their resource and checked the absolute wake returned by both implementations. Each binary used the same allocated storage, release profile and source path. Six orders alternated the previous release, the candidate and a second launch of the previous binary. Every case had seven batches of 2,048 wake calls per launch, giving 3,096,576 timed calls in total. The per-launch value is its median batch time. The spread column is the median absolute difference between identical launches in the same round. A separate pair of executables counted congestion calls with instrumentation enabled.

| Eligible interests and peer arrangement | Congestion checks, previous → changed | Previous ns | Changed ns | Identical spread ns |
| --- | ---: | ---: | ---: | ---: |
| Empty | 0 → 0 | 23.5 | 23.3 | 0.2 |
| One held | 1 → 1 | 45.8 | 38.1 | 1.0 |
| Four on one held peer | 4 → 1 | 152.8 | 85.2 | 6.6 |
| 32 on one held peer | 32 → 1 | 3,812.4 | 512.5 | 59.9 |
| 32 alternating between two held peers | 32 → 32 | 2,909.9 | 2,671.0 | 37.7 |
| 32 distinct held peers | 32 → 32 | 2,302.2 | 2,172.3 | 65.2 |
| 16 held on one peer followed by a free peer | 17 → 2 | 1,493.0 | 313.8 | 4.9 |

All six rounds improved against both previous launches for the four- and 32-interest shared-peer cases and for the later free peer. Empty-table movement was within identical-launch variation. Alternating and distinct peers also measured faster here, with equal congestion-call counts. The measurements do not isolate the cause of those two timing differences. Windows end-to-end CPU, UDP latency, and ESP32-S3 worker CPU require their own comparisons.

## Delivery and evidence

Separate App tests registered subscriptions, held a response CON outstanding, and acknowledged it. Grouped and alternating interests allowed a different physical peer to receive a notification during the hold. Another test put two installed OSCORE associations on one physical endpoint. The second waited for the first association’s CON to be acknowledged and then authenticated its own notification payload. The regression in `src/app/tests.rs` also checks a future NON hold, a later free peer, removal and hold expiry. All three ran on the previous and candidate implementations.

The matched measurement source was `113b12e` plus patch `0c2d7a05`. Its wake function body matches `27dad9b` byte for byte after newline normalization. The additional changes in that commit are rustdoc and the focused regression. The receipt contains function hashes, both release executable identities, all batch counts and elapsed times, the separate congestion counters and both delivery-test results. [Windows source, timing and delivery receipt](OBSERVE-SHARED-PEER-20261130.json.gz)

## Native Linux UDP

With four registered watchers and a separate CON outstanding, both revisions delivered an update to a free peer while the first peer waited for its ACK. When all watchers shared the held peer, a delayed wire ACK woke the sleeping server and delivery resumed. Letting the timer expire first produced a byte-identical retransmission with the same message ID. These checks used real unprotected UDP sockets and the buffered Tokio adapter. [Socket delivery and retransmission receipt](OBSERVE-SHARED-PEER-20261130-UDP.json.gz)

The separate ordinary-read campaign compared `27dad9b`, `113b12e`, an identical launch of `113b12e` and stock libcoap `851533c3`. It verified 550,400 complete reads in 128 windows with 2,483,200 datagrams in each direction. Both empty ACKs counted for every block. There were 91 missed pacing periods and zero dropped starts. No subscriptions were pending during these reads.

Read each pair below as **Coaptic / libcoap**. At 800 offered reads/s, compare CPU and latency. At capacity, throughput measures how many verified reads finished per second. CPU columns are microseconds scheduled on the respective worker per verified read. The receipt also contains process CPU, per-worker run-queue delay and all individual results.

| Bytes | Security | Load | Reads/s | Server CPU µs | Client CPU µs | p50 µs | p99 µs | Server RSS MiB | Client RSS MiB |
|---:|---|---|---:|---:|---:|---:|---:|---:|---:|
| 64 | unprotected | 800/s | 800 / 800 | 41.4 / 42.4 | 54.4 / 54.2 | 43.4 / 44.8 | 118.6 / 92.1 | 3.34 / 2.64 | 2.85 / 2.83 |
| 64 | unprotected | capacity | 42,761 / 37,482 | 21.2 / 24.6 | 23.4 / 26.7 | 22.2 / 25.9 | 38.8 / 40.9 | 3.28 / 2.64 | 2.90 / 2.90 |
| 64 | OSCORE | 800/s | 800 / 800 | 43.6 / 46.2 | 58.0 / 60.4 | 46.5 / 49.7 | 100.0 / 108.7 | 3.34 / 2.78 | 2.88 / 2.85 |
| 64 | OSCORE | capacity | 38,887 / 35,254 | 22.6 / 26.1 | 25.7 / 28.4 | 24.4 / 27.2 | 45.2 / 45.9 | 3.30 / 2.69 | 2.86 / 2.82 |
| 4096 | unprotected | 800/s | 800 / 800 | 127.4 / 142.0 | 148.3 / 162.2 | 136.9 / 150.5 | 213.8 / 226.8 | 3.33 / 2.70 | 2.90 / 2.90 |
| 4096 | unprotected | capacity | 13,651 / 12,686 | 67.8 / 73.0 | 74.0 / 79.3 | 74.5 / 72.1 | 113.4 / 116.1 | 3.28 / 2.60 | 2.90 / 2.84 |
| 4096 | OSCORE | 800/s | 800 / 800 | 143.5 / 158.5 | 173.0 / 190.7 | 161.7 / 180.4 | 263.4 / 281.2 | 3.31 / 2.81 | 2.87 / 2.82 |
| 4096 | OSCORE | capacity | 12,594 / 11,031 | 69.4 / 78.9 | 79.4 / 90.6 | 76.0 / 89.1 | 115.6 / 122.6 | 3.37 / 2.73 | 2.91 / 2.89 |

Coaptic led median capacity throughput in all four workloads. Individual orders favored Coaptic in four of four small unprotected, three of four small OSCORE, two of four large unprotected and three of four large OSCORE comparisons. Libcoap used less resident memory in every pairing. Its tail latency for small unprotected paced reads was lower in all four rounds, by a paired median of 20.1 µs.

Against previous Coaptic, small unprotected capacity improved by 1,317 reads/s and server scheduled time fell 0.61 µs/read, against identical-binary spreads of 443 reads/s and 0.23 µs/read. All eight p99 differences and the other three capacity throughput changes stayed within identical-run variation. Source-matched executables had different code layouts. The ordinary-read results cannot establish a speedup from sharing a congestion check that only runs with eligible subscriptions. The Linux source archive passed 1,319 all-feature and 795 default-disabled unit and documentation tests. It omitted the integration-test directory. [Ordinary UDP comparison, test counts and executable identities](OBSERVE-SHARED-PEER-20261130-LINUX.json.gz)

## Alternative considered and final checks

A separate candidate marked the positions of other subscriptions on a peer while scanning the table. On 32 alternating subscriptions its wake query took 84% less time than the consecutive-peer implementation. When those 32 peers were distinct, the same query took 81% longer. Returning the first ready peer took 85% longer, even though the number of table visits was identical. With 133 subscriptions on one peer, the machine-word window forced three congestion checks and took 87% longer. These regressions repeated in all six orders. We kept consecutive-peer reuse. [Alternate source identities, counts and timing windows](OBSERVE-WAKE-ALTERNATIVE-20261130.json.gz)

The full Windows suite passed 1,745 tests with all features and 1,074 with default features disabled. Each run covered 51 test groups and had one ignored test. Both strict all-target Clippy runs passed. The review follow-up clarified one loop comment. [Test counts and log digests](OBSERVE-WAKE-CHECKS-20261130.json)
