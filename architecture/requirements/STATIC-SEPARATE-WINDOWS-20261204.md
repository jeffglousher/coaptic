# Windows cost of serving immutable separate Block2 responses

Six balanced orders compare the static-body trial with two launches of the identical previous executable at `23e5084`. The client checked every response body and the empty request and response acknowledgments for each separate confirmable exchange. The ordinary workload uses the frozen verifier. The 32 KiB and 128 KiB runs use a common widened verifier with the same bootstrap, content checks and 60,000-datagram guard. Server PEs and their symbols stay fixed across sizes.

The ordinary cohort verified 1,303,200 reads in 144 windows, with 188 missed pacing periods and zero dropped starts. The large-body capacity cohort verified another 23,040 reads in 72 windows and exchanged 2,359,296 datagrams in each direction.

## Profiler-off endpoints

Each arrow goes from the median of the within-round mean of the two previous launches to the changed server's median. CPU is process user plus kernel time in µs per verified read, per role. Latency is in µs. Working set includes the executable and runtime. Private commit and process cycles are in the receipt.

| Body and mode | Load | Reads/s | Server CPU | Client CPU | p50 | p99 | Server resident MiB | Client resident MiB |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| 64 B unprotected | 800/s | 800 → 800 | 61.8 → 74.9 | 70.0 → 78.1 | 65.9 → 63.5 | 106.2 → 109.8 | 6.14 → 6.10 | 4.98 → 4.99 |
| 64 B unprotected | Capacity | 38,371 → 38,711 | 26.0 → 25.1 | 26.2 → 25.7 | 24.0 → 24.1 | 50.7 → 50.8 | 6.12 → 6.09 | 5.14 → 5.14 |
| 64 B OSCORE | 800/s | 800 → 800 | 74.9 → 55.3 | 89.5 → 78.1 | 69.4 → 71.5 | 127.3 → 110.8 | 6.23 → 6.21 | 5.06 → 5.06 |
| 64 B OSCORE | Capacity | 33,397 → 34,602 | 29.3 → 28.6 | 29.8 → 29.0 | 26.5 → 26.2 | 63.3 → 57.5 | 6.23 → 6.21 | 5.22 → 5.22 |
| 4 KiB unprotected | 800/s | 800 → 800 | 127.0 → 166.0 | 151.4 → 192.1 | 148.9 → 147.3 | 282.8 → 275.9 | 6.19 → 6.17 | 5.01 → 5.01 |
| 4 KiB unprotected | Capacity | 8,800 → 8,936 | 111.9 → 109.8 | 111.9 → 111.9 | 102.1 → 100.8 | 214.0 → 211.3 | 6.19 → 6.17 | 5.04 → 5.04 |
| 4 KiB OSCORE | 800/s | 800 → 800 | 143.2 → 182.3 | 167.6 → 179.0 | 168.6 → 166.9 | 331.0 → 317.2 | 6.30 → 6.28 | 5.09 → 5.09 |
| 4 KiB OSCORE | Capacity | 7,558 → 7,735 | 128.8 → 126.7 | 132.0 → 129.9 | 119.0 → 117.5 | 259.1 → 252.1 | 6.29 → 6.28 | 5.12 → 5.12 |
| 32 KiB unprotected | Capacity | 1,206 → 1,274 | 824.0 → 778.2 | 824.0 → 778.2 | 817.2 → 769.6 | 1,106.5 → 1,165.3 | 6.29 → 6.27 | 5.07 → 5.07 |
| 32 KiB OSCORE | Capacity | 1,058 → 1,082 | 938.4 → 900.3 | 938.4 → 915.5 | 922.8 → 895.8 | 1,255.5 → 1,249.1 | 6.39 → 6.38 | 5.14 → 5.14 |
| 128 KiB unprotected | Capacity | 268 → 317 | 3,723.1 → 3,112.8 | 3,723.1 → 3,112.8 | 3,653.4 → 3,128.1 | 4,802.9 → 3,461.7 | 6.66 → 6.64 | 5.35 → 5.35 |
| 128 KiB OSCORE | Capacity | 237 → 251 | 4,150.4 → 3,967.3 | 4,180.9 → 3,967.3 | 4,103.4 → 3,752.3 | 5,352.1 → 6,175.0 | 6.77 → 6.76 | 5.42 → 5.42 |

## Interpretation

At 128 KiB, paired server CPU fell by 671 µs/read unprotected and 397 µs/read under OSCORE. The difference between repeat launches was 122 and 183 µs respectively. Server cycles also fell by 2.07 million and 1.58 million per read. The paired throughput gains were 52 and 28 reads/s. The unprotected server used less CPU than both controls in six of six rounds. The protected server did so in four. At 32 KiB the unprotected CPU reduction repeated. The protected rate and CPU changes fit inside identical-run variation.

Endpoint medians and paired differences can disagree. For 128 KiB OSCORE, the candidate's p99 endpoint median was higher. Its median within-round change was −740 µs, with an 837 µs identical-run spread. The data support a median-latency improvement and leave that tail unresolved.

At 64 B and 4 KiB capacity, all four paired charged server CPU changes fit within the identical-executable spread. The high-throughput capacity gain at 128 KiB does not answer the original Windows CPU target for either ordinary body size.

The first paced 4 KiB OSCORE run used 42.32 microseconds more charged server CPU per read, exceeding its 32.55 microsecond identical-executable spread. A longer six-order repeat at 800 reads/s verified 115,200 reads in 18 windows with 18 missed pacing periods and zero dropped starts. Server CPU fell by 6.10 microseconds against 46.39 microseconds of control variation. The candidate never exceeded both controls. Its paired p99 fell by 1.68 microseconds against a 12.30 microsecond spread. The longer run did not reproduce the initial CPU increase. [Source, per-window counts, role metrics and paired controls](WINDOWS-STATIC-SEPARATE-20261204.json.gz)
