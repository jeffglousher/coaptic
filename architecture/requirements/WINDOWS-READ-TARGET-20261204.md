# Windows read capacity and CPU target

Coaptic completed more verified reads per second than stock libcoap in all four capacity workloads. Unprotected 4 KiB reads illustrate why throughput and CPU must be compared separately. Coaptic completed 9,291 reads/s against C's 8,512, while using 8.7% more server CPU per read in paired rounds. All eight historical CPU comparisons remain above the project's target of half the original server CPU per read.

The four arms were the static Block2 server released in #841, previous Coaptic at `23e5084`, original Coaptic at `b8f44fa`, and stock libcoap. Each used the same verifier, security mode and response exchange. The 128 profiler-off windows completed 1,158,400 verified reads, with 4,198,400 datagrams in each direction, 33 missed pacing periods and zero dropped starts. For a 64 B response, each peer sends two datagrams. For a 4 KiB response each sends eight. [Per-window server and client measurements, wire checks and binary identities](WINDOWS-READ-TARGET-20261204.json.gz)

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

Small paced windows are sensitive to the Windows process CPU accounting interval. In the 64 B OSCORE paced cell, charged server CPU increased by 107.8% relative to the original and server cycles fell by 4.6% in paired rounds. At 4 KiB unprotected and paced, charged CPU fell by 46.7% while cycles fell by 10.6%. Both readings are retained. The target uses charged CPU. The separate longer static-versus-previous repeat tested a different comparison. [Isolated static change and six-order repeats](STATIC-SEPARATE-WINDOWS-20261204.md)

## Where C saved CPU at unprotected 4 KiB capacity

A second experiment bracketed worker-state and stack sampling with uninstrumented windows on the same frozen Windows binaries. Across 48 windows, the client verified 355,200 reads. With observers off, the Coaptic and C server medians were 101.35 and 95.02 µs/read. After averaging the before and after observer-off windows within each bracket and pairing the two servers, the C server used 13.20 µs less kernel CPU and 6.33 µs more user CPU per read. C also used more client CPU. The observer-off endpoint medians were 101.35 and 116.13 µs/read for the same client serving Coaptic and C respectively. Kernel and user figures use separate medians and need not sum to the median total.

Both servers received two datagrams and sent two datagrams for every block. An independent wire driver verified another 8,192 reads and timed all four individual block exchanges. Across the four blocks, the median within-round request-to-response difference favored C by 0.45–0.90 µs. The interval between the empty ACK and the response differed by at most 0.05 µs. The observed server CPU difference spans the exchange. Wall-stack observations include sleeping in socket code and cannot assign execution time to a particular kernel operation. The receipt includes per-observer distortion, paired process costs and the symbol map verified against the frozen C executable. [Windows attribution and individual block timings](WINDOWS-READ-TARGET-20261204.json.gz)
