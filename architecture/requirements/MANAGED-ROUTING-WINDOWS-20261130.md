# Windows ordinary-read qualification for f4dc8f9

The Windows release comparison used exact f4dc8f9d363ccdc93528f03e2a8e1639340367e9 and 27dad9b2c6e99f2bb51899ce2e5f62aca2d8ad94. The same fixture and lock rebuilt both library and server, and the fixture stage was restored. The same client completed unprotected and primary-context OSCORE reads at 800/s and capacity, using 64-byte and 4 KiB bodies, 1 KiB blocks and one outstanding read. Both empty ACKs and the complete payload were verified. The Windows ordinary-read fixture uses the primary context. Managed Linux ingress is a separate experiment.

The four-arm comparison verified 1,414,400 reads across 128 profiling-off windows, and the separate two-arm historical comparison verified 181,920 across 32 profiling-off windows. They recorded 79 and zero missed offered periods, respectively. All 40 pre/post wire checks passed. No measured read failed, cancelled or went unattempted. The Windows results compare the candidate with the average of two launches of the exact previous executable in each round. The historical pairs compare directly with frozen b8f44fa.

- Unprotected, 64 B. Capacity -0.05% versus the previous mean, 1.41% identical-executable spread, and +24.28% versus stock libcoap. Historical charged CPU -5.00% and cycles -6.83% at capacity. The remaining cut from the measured charged CPU to half of the original is 47.37%.
- Unprotected, 4 KiB. Capacity +0.48% versus the previous mean, 2.16% identical-executable spread, and +19.69% versus stock libcoap. Historical charged CPU -2.00% and cycles -4.83% at capacity. The remaining cut from the measured charged CPU to half of the original is 48.98%.
- OSCORE, 64 B. Capacity -2.34% versus the previous mean, 3.73% identical-executable spread, and +135.25% versus stock libcoap. Historical charged CPU -4.02% and cycles -6.67% at capacity. The remaining cut from the measured charged CPU to half of the original is 47.90%.
- OSCORE, 4 KiB. Capacity +2.62% versus the previous mean, 2.03% identical-executable spread, and +128.61% versus stock libcoap. Historical charged CPU -3.45% and cycles -4.15% at capacity. The remaining cut from the measured charged CPU to half of the original is 48.21%.

Both 50% historical charged server CPU goals remain open. At 800/s, the small unprotected historical pair showed 73.19% lower charged CPU and 5.30% lower cycles. The charging clock is quantized in short Windows windows. The other three paced charged CPU changes were +7.46%, +31.67% and −6.83% for unprotected 4 KiB, OSCORE 64 B and OSCORE 4 KiB, respectively.

Small OSCORE capacity p99 rose in all four pairs, with a median increase of 7.78 µs (19.62%) and 1.50 µs (4.15%) identical-executable spread. Large OSCORE capacity throughput rose 2.62% and charged CPU fell 2.63%, with spreads of 2.03% and 1.80%. Keep both findings scoped to four paired rounds. Native Linux ordinary-read capacity stayed within identical-executable variation in every workload. The managed Linux ingress cost fell by 114 ns for one matching recipient and 64 ns for a last-slot match out of 32, with a whole-exchange increase of 15 ns in the latter case against 63 ns spread.

The separate observer cohort verified 19,200 reads over six off/on/off windows. The selected unprotected worker was waiting in 94 of 100 snapshots. The OSCORE sampler collected 3,438 inclusive wall-stack snapshots. The first report counted 2,508 because it kept only the last row for each symbolized stack. The corrected total sums every row's weight. Sampling raised p99 by 6.30 ms relative to the mean of its two observer-off brackets. These snapshots include waiting and overlapping frames and are recorded separately from the matched timings.

## Did the small OSCORE latency increase repeat?

On 2026-12-04 UTC, the same release binaries and client completed 538,200 additional 64-byte protected reads at capacity. Each of the six possible orders ran the previous server twice and the candidate once, with 29,900 reads per window. Every read verified its body. The exchange used 1,076,400 datagrams in each direction, including empty ACKs. Each binary also passed a wire check before and after timing.

The paired p99 change was **−0.40 µs**, against **1.45 µs** of variation between two launches of the previous binary. The candidate was above both controls once and below both four times. The earlier +7.78 µs increase did not repeat.

| Measure | Previous | Candidate | Paired change | Identical-run spread |
| --- | ---: | ---: | ---: | ---: |
| Verified reads/s | 38,855 | 39,035 | +487 | 976 |
| Server process CPU, µs/read | 25.87 | 25.61 | −0.26 | 0.52 |
| Client process CPU, µs/read | 25.87 | 25.61 | −0.26 | 0.52 |
| Latency p50, µs | 24.70 | 24.55 | −0.15 | 0.20 |
| Latency p99, µs | 32.95 | 32.10 | −0.40 | 1.45 |
| Server working set, MiB | 6.222 | 6.219 | −0.004 | 0.008 |
| Client working set, MiB | 5.261 | 5.260 | −0.001 | 0.002 |

Previous and candidate columns are medians. The paired change is computed within each round against the mean of its two controls, then summarized by the median. The spread is the median absolute difference between those controls. CPU, throughput, memory and both process cycle counts also fell within that spread. This cohort measured the managed-routing revisions named above. The later Engine retarget correction has separate correctness coverage. [Six-order receipt](MANAGED-ROUTING-OSCORE-REPEAT-20261204.json.gz)

[Machine-readable Windows evidence](INTEGRATED-WINDOWS.json.gz). SHA-256 `8f55f1267c8ab003a94d0ee7a2fcf3cf7d3044f264408630a53ec049cbe0c107`.
