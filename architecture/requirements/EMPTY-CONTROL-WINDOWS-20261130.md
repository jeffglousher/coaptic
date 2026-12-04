# Windows empty-control staging qualification

The production candidate recognizes a complete four-byte empty ACK or RST while borrowing its RX slot. In this separate-CON fixture it avoids one 4-byte staging copy and one generic decode per returned response ACK, or 4 bytes per 64-byte read and 16 bytes per four-block read. Those are source counts bound to packet counts. The full-read results supply no repeatable material p99 increase and no repeatable complete-read efficiency gain.

Exact candidate `5b62e88f8dca520b7e645c8ba0f7d2b1c09c4251`; frozen previous release `3ee127d99b2ab414f3d33ae6753cda2e149a781a`. The previous release archive differs from `113b12ed542524ba5bf8ef302a4b20157313ac39` only in the test-gated `src/app/tests.rs`. The exact candidate PE SHA-256 is `b0a8cbc6d05656a360253a22fa4ed707935d9efc8047346df470d7ff1ca76565`, built with alloc, oscore and std. The same-stage paired artifact used identical fixture, lock, capacities and release settings. Matching PDBs and source/executable hashes are retained. The candidate .text was 7,674,977 bytes, down 11,776 bytes from the previous PE. The receipt labels the candidate `pin` in the broad/direct/profile rows and `candidate` in the targeted controls. `sham` launches the identical previous PE. `C` is stock libcoap revision 851533c with the matched peer fixtures.

All 214 windows verified 2,219,120 measured reads with exact client packet totals and complete bodies. The 128-window matched cohort used previous, its identical executable repeat, candidate, and stock libcoap in four balanced orders. Each size and security mode ran both at 800/s and capacity. Twenty-four pre/post wire checks verified both empty ACK roles and complete bodies. A further 32 windows compared the candidate directly with historical b8f44fa, with 16 pre/post wire checks. All cohorts used the frozen client, one outstanding read, and 32 warmups. The broad cohort recorded 132 missed offered periods and zero failed, unattempted or cancelled reads.

Each number below compares the candidate against the mean of the two previous runs in the same round. The number after the slash is the median absolute spread between the two identical previous runs. Relative values are medians of per-round percentages. Server and client CPU and cycles are per verified read. The receipt includes absolute per-arm values, client and server working set, private bytes, peak working set, pacing lateness and the direction of every pair.

| Workload | Rate | Server CPU | Server cycles | Client CPU | Client cycles | p50 | p99 | Server WS |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| unprotected-64-800 | +0.00% / 0.00% | -15.79% / 44.96% | -0.15% / 0.53% | -3.17% / 60.75% | -0.00% / 0.53% | -0.83% / 1.16% | +0.07% / 1.28% | -0.06% / 0.10% |
| unprotected-64-cap | +1.40% / 6.81% | -3.85% / 5.13% | -1.78% / 6.25% | -1.88% / 6.50% | -1.48% / 6.76% | -1.27% / 1.27% | +24.36% / 41.59% | +0.02% / 0.19% |
| unprotected-4096-800 | +0.00% / 0.00% | -0.18% / 2.65% | -0.82% / 5.47% | +0.10% / 8.04% | -0.42% / 1.91% | -1.16% / 1.50% | -2.44% / 5.99% | -0.10% / 0.13% |
| unprotected-4096-cap | +0.59% / 2.89% | -1.55% / 3.14% | -0.67% / 2.50% | -0.53% / 3.09% | -0.61% / 2.79% | -1.85% / 0.96% | +30.00% / 30.72% | +0.03% / 0.06% |
| oscore-64-800 | -0.00% / 0.00% | +17.36% / 6.35% | -2.38% / 2.85% | +4.40% / 26.12% | -0.65% / 1.78% | -0.73% / 0.96% | -0.67% / 2.98% | +0.02% / 0.06% |
| oscore-64-cap | -1.18% / 3.14% | -0.55% / 3.67% | +1.21% / 3.01% | -0.55% / 3.67% | +1.25% / 3.14% | -0.40% / 1.18% | -2.47% / 14.85% | +0.00% / 0.09% |
| oscore-4096-800 | +0.00% / 0.00% | +7.35% / 28.31% | +0.74% / 2.45% | +12.73% / 22.99% | +1.36% / 0.98% | -0.19% / 0.41% | +1.08% / 3.11% | -0.12% / 0.19% |
| oscore-4096-cap | +2.37% / 2.66% | -1.78% / 1.79% | -1.96% / 2.60% | -3.53% / 2.72% | -2.28% / 2.63% | +0.07% / 1.32% | -22.15% / 19.64% | -0.22% / 0.00% |

Unprotected capacity tail follow-up used exact binaries and all six orders of candidate, previous and identical previous. It verified 24,000 or 7,400 complete reads per window at the respective sizes. The initial absolute p99 increases were 8.43 and 37.45 microseconds at 64 B and 4 KiB, with identical spreads of 16.30 and 46.95 microseconds.

| Size | Previous p99 median µs | Candidate p99 median µs | Paired p99 delta µs | Identical spread µs | Higher rounds |
|---|---:|---:|---:|---:|---:|
| 64 B | 41.65 | 38.50 | +1.25 | 10.25 | 4/6 |
| 4096 B | 193.25 | 194.55 | +1.20 | 5.20 | 4/6 |

The 4 KiB follow-up showed −1.85% throughput and +1.85% server cycles, beyond 0.63% and 0.99% identical spreads, with four adverse rounds out of six. The broad cell moved the other way within its larger spread. Small paced OSCORE charged server CPU rose 17.36% in the broad comparison while cycles fell 2.38%. Charged CPU time had a coarse Windows accounting tick. These results keep host cost improvement open. No Windows stratum establishes the 50% server CPU reduction goal against the historical project baseline.

| Workload | Historical server CPU delta | Historical server cycles delta | C server CPU delta | C server cycles delta |
|---|---:|---:|---:|---:|
| unprotected-64-800 | -1.28% | -2.88% | +36.90% | +37.86% |
| unprotected-64-cap | -2.50% | -1.38% | -5.20% | -4.61% |
| unprotected-4096-800 | +37.37% | -4.52% | +29.09% | +22.02% |
| unprotected-4096-cap | -9.40% | -9.62% | -3.96% | -5.51% |
| oscore-64-800 | -43.63% | -2.97% | +3.64% | -26.01% |
| oscore-64-cap | -6.93% | -6.59% | -53.63% | -52.07% |
| oscore-4096-800 | +7.73% | -2.65% | -25.11% | -32.64% |
| oscore-4096-cap | -3.45% | -5.38% | -51.03% | -51.27% |

PDB-scoped wall stacks sampled 3,420 previous and 3,328 candidate snapshots after summing every row's weight. The respective inclusive counts were 22 and 23 for control_route and four and two for decode. The previous had 11 observations of copy_rx and the candidate had 14 of stage_rx. Sparse and potentially inlined frames do not count calls or estimate exclusive cycles. Stack-on p99 increased 6.41 and 6.29 ms versus each off bracket. Separate PID/thread snapshots found 88/99 and 94/97 waits for candidate and original unprotected, and 95/102 and 97/101 under OSCORE. State counts and inclusive wall frames are distinct from charged process CPU. All observer-on traffic was excluded from the performance cohorts.

[Compact Windows receipt](EMPTY-CONTROL-WINDOWS-20261130.json.gz) has SHA-256 `f774f8fb5023e946492712241853ce354c311ae3ae34ac563e73cf2ea5c057ac`. The internal broad/direct/profile receipt is `2ace209ccea642b20747eace7be48eed2696c1076333a5491e1df0d9bd7d4c25` and the targeted capacity receipt is `3279cec01b6a66a617051650aeeff209b9267c7cf4e35b16604329bee3c4aee3`.
