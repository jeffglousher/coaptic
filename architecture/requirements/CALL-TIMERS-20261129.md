# Find the earliest eligible Call deadline once

Selecting a wake time used to look up completed replies and exchange ownership for each active Call before comparing its deadlines. The event loop repeatedly asks this question when it receives, progresses or sends a datagram. A live row can contribute a cooldown, a Q-Block pacing time, a request deadline and an exchange lifetime. After applying the requested lower bound and timers that are independent of ownership, the new search checks owners only if one of that Call's remaining times would improve the current answer. An earlier exchange lifetime still needs a matching exchange. A Call deadline survives exchange detachment. Replies and live observations retain their existing eligibility rules. There is no cache to invalidate or extra memory to reserve.

## Effect on real reads

One fixed Coaptic server ran in its own process. Each client used the normal Tokio adapter, a fixed Service App with 32 Call slots, one UDP endpoint, no blockwise storage and unprotected NON GETs. A burst held 1, 8 or 24 requests in flight. The client checked each Call, 2.05 code, ETag and all 64 response bytes. The server binary stayed fixed within each operating system. The client implementations alternated order for eight pairs per width. The long windows each verified 49,152 reads after warmup. Rates are medians of whole windows. CPU is process time per verified operation. Latency includes the Call's send, wait, dispatch and collection; operations in a burst overlap.

| Host | Outstanding | Verified reads/s before and after | Client CPU (us) | Server CPU (us) | p50 (us) | p99 (us) |
|---|---:|---:|---:|---:|---:|---:|
| Windows | 1 | 33,511 to 34,717 | 23.84 to 24.48 | 20.50 to 19.87 | 27.9 to 27.6 | 56.5 to 49.7 |
| Windows | 8 | 97,489 to 106,775 | 10.17 to 9.54 | 9.22 to 8.74 | 45.6 to 40.2 | 64.2 to 60.4 |
| Windows | 24 | 88,760 to 100,803 | 11.44 to 9.86 | 8.27 to 7.95 | 149.4 to 126.2 | 188.8 to 171.1 |
| Linux | 1 | 61,051 to 61,136 | 10.58 to 10.58 | 9.15 to 9.05 | 15.3 to 15.4 | 26.6 to 26.9 |
| Linux | 8 | 144,587 to 160,859 | 6.71 to 6.00 | 5.29 to 5.09 | 31.0 to 26.6 | 47.2 to 45.4 |
| Linux | 24 | 124,256 to 147,128 | 7.93 to 6.71 | 4.88 to 4.88 | 109.4 to 86.6 | 132.7 to 114.4 |

At 8 and 24 Calls, throughput rose in every long-window pair on each host. With one Call, Windows client CPU increased slightly and Linux client CPU was level. The effect grows as the search avoids redundant ownership walks. The fixed Windows client App's inline size stayed 207,784 bytes. The Linux App's inline size stayed 207,784 bytes.
The compressed receipt includes the client and server RSS in each window, along with their CPU, rates and latency. Combined across both hosts, the two long-window cohorts verified 4,718,592 reads.

## Isolated cost and correctness

On Windows, with equal deadlines, median time per public `next_timeout()` call fell from 98.5 to 92.5 ns at one active Call, 242 to 115 ns at eight, and 661 to 169 ns at 24. With 24 strictly decreasing deadlines, where each successive Call can win, it fell from 693.5 to 434.5 ns. All nine width/order combinations improved in eight alternating process pairs each. The measurement includes the other configured Service timer tables and uses the same stack, pools and compile options for both arms.

The regression covers ownership of a detached exchange, a completed reply, a retired row with stale Q pacing, a live zero deadline, an independent cooldown and an exclusive lower bound equal to a candidate. Workspace tests also cover retry, cancellation, refusal, Observe and slot reuse. These are concurrency and client results. The 50% server CPU targets in unprotected and established OSCORE mode remain open separately.

[Per-window results, exact isolated probe and verified client workload](CALL-TIMERS-20261129.json.gz)

The measured client used the frozen timer source with SHA-256 `05e8e239d2bf312a27dd5b3f42ae22a81498a7cf3443ebd16812ca92eda795e2`. Before merge at `20a8db1`, that file gained a unit test and two expressions were reformatted. The release timer logic matches the measured candidate.
