# Four independent native Linux peers and TX headroom

At four unprotected UDP peers, increasing Coaptic's TX capacity from four to five slots and allowing the allocating backend's corresponding fifth exchange row removed the observed admission refusals. Five-TX Coaptic, its identical repeat and libcoap completed all planned reads. The four-TX arm remained bounded at three observed verified live lanes and returned explicit overload responses. This comparison uses the matched 64-byte separate-CON fixture.

## Source and fixture

The two Coaptic configurations use one same-path release ELF `14782307ea9c5eaa293b97bc89b20da7089abc3084539d1ce20f85397be82f68`. The measured storage source is LF-normalized equivalent to the compiled production inputs at `42be1f7b49dffc05ca0559ea2fe04f76477c6536`, as recorded in the table qualification. The private benchmark entry adds only a startup four- or five-TX selection to the existing HostControl capacity declaration. libcoap uses upstream `851533c3cf63d16984d370ce39d586ecb3694971` and the prior matched handler ELF `595c0c1d522a03438bfd77b2001cb2c57b2e2aeeffe1d7816542c9fea74ec8ab`. The lock, fixture archive, controller, client, source files and startup entry digests are in the receipt. Cargo reported `fresh: false` for the Coaptic library, heap probe and benchmark server, indicating that it rebuilt all three. The archive label is `0be7740`. The two storage-file hashes identify the applied `42be1f7` change. All other declared capacities stayed fixed. This study uses unprotected traffic because the fixture has no independently configured authenticated context per peer.

The exact requested heap increases from 23,446 to 25,145 bytes, an increment of 1,699 bytes. The added datagram payload is 1,472 bytes. The remaining 227 bytes cover the extra TX metadata, flags and exchange row. The exported probe values are the two exact byte limits. Before printing each limit, the Rust probe asserted that construction succeeded at the limit and failed one byte below it. Its source SHA-256 is `1c14fb1e287629e698c6064c1a968d9b3148d2c2c5daa4bd935c0825fb5087b9`. AllocMemory remains 592 inline bytes. Those sizes are distinct from process RSS.

## Admission, replay and reuse

Four sockets used disjoint request identifiers, with one CON outstanding per socket. The held-owner control issued reads serially and held each final data ACK. At four TX slots it observed three accepted response CONs and a correlated fourth piggyback `5.03` ACK, with the same request MID and token, Max-Age 1 and an empty payload. At five TX slots and in libcoap it held four verified separate response CONs. Both Coaptic configurations replayed the original empty ACK for a duplicate accepted request at that verified occupancy. The receipt records the matching empty-ACK MID and absence of an extra response. The probe set a 25 ms socket timeout for that check. Its source SHA-256 is `907688c373f82924d894079e4a222f8894298d247c01e745f69665496fa34c17`. On the four-TX server, ACKing one held response was sufficient for a fresh read on the originally refused fourth socket. All four original sockets then completed a fresh read with both empty ACKs after full ACK release. All controls passed before and after timing.

The timed verifier checked response type, original empty ACK MID, complete contents, fixture ETag, response MID and final empty ACK. It recorded issued, completed, correlated refusal, wire counts, same-socket recovery and successful interval evidence per lane. Peak live lanes span each successful request send through final data receive. That measure and serial held-CON occupancy are recorded separately. No timed retries or dropped starts were accepted.

## Matched windows

Four balanced order rounds per rate used four independently pinned blocking Python client processes and the same pinned server core. One capacity window attempted 4,800 reads and each 800/s window attempted 3,200. Each process warmed with 32 reads before the measurement gate. Process CPU and RSS were sampled between warmup and post-window recovery. Read latency ends after body verification and ACK send. The capacity figures include the verifier's own workload and scheduling. Client RSS sums four process snapshots, which can count shared mappings repeatedly. CPU values in the table are scheduled microseconds per fully verified read. For the four-TX arm they include refusal processing. The receipt separately gives per-attempt CPU, tick-accounted process CPU and run queue for each endpoint.

| Load | Server | Attempted / verified / refused | Peak verified lanes | Verified reads/s | p50 µs | p99 µs | Server scheduled µs/read | Clients scheduled µs/read | Server RSS MiB | Clients RSS MiB |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 800/s | Coaptic 4 TX | 12,800 / 9,750 / 3,050 | 3 | 610.2 | 318.33 | 689.01 | 55.00 | 468.61 | 3.27 | 158.55 |
| 800/s | Coaptic 5 TX | 12,800 / 12,800 / 0 | 4 | 800.9 | 306.15 | 704.76 | 45.91 | 353.73 | 3.32 | 158.44 |
| 800/s | Coaptic 5 TX repeat | 12,800 / 12,800 / 0 | 4 | 800.9 | 307.77 | 574.92 | 39.07 | 355.97 | 3.33 | 158.22 |
| 800/s | libcoap | 12,800 / 12,800 / 0 | 4 | 800.9 | 325.75 | 543.39 | 47.96 | 372.62 | 2.65 | 158.12 |
| Capacity | Coaptic 4 TX | 19,200 / 14,411 / 4,789 | 3 | 54,529.1 | 53.16 | 84.20 | 15.18 | 61.59 | 3.29 | 159.34 |
| Capacity | Coaptic 5 TX | 19,200 / 19,200 / 0 | 4 | 72,883.0 | 50.54 | 79.29 | 12.48 | 49.20 | 3.29 | 158.86 |
| Capacity | Coaptic 5 TX repeat | 19,200 / 19,200 / 0 | 4 | 73,062.1 | 50.77 | 75.38 | 12.51 | 49.08 | 3.34 | 158.85 |
| Capacity | libcoap | 19,200 / 19,200 / 0 | 4 | 67,813.4 | 54.54 | 89.33 | 14.54 | 48.88 | 2.75 | 159.22 |

At capacity the four-TX arm spent 11.40 µs of scheduled server CPU per attempt and 15.18 µs per verified read. The five-TX arm spent 12.48 µs on either denominator because every attempt completed. Five-TX Coaptic finished the same 4,800 reads sooner than libcoap in all four rounds. The paired median of mean five-TX Coaptic minus libcoap was +5,458 reads/s, −12.66 µs p99 and −2.07 µs/read scheduled server CPU. The identical Coaptic arms differed by median absolute amounts of 982 reads/s, 8.06 µs p99, and 0.10 µs/read scheduled server CPU. Five-TX Coaptic used about 565 KiB more server RSS. At 800/s the paired p99 difference was +82.71 µs, within the 121.45 µs identical-Coaptic spread. The high paced Python costs include each lane's clock-based start pacing.

The initial pilot stopped on an incorrect validation assumption about refusal placeholders in the per-lane response MID vector. The revised gate checks the IDs that have verified final receive timestamps. The pilot's startup and held controls are retained separately and it contributes no timed samples. The owned app, source and output were removed after hash-verified export and the prior app remained stopped.

[Window counts, endpoint measurements and held-response controls](FOUR-PEER-HEADROOM-20261130.json.gz) have SHA-256 `12f35b45fdd3b1f417ec7d9b329236a27b10c946141cd511d904b16ff6bc0c68`. The 32 windows attempted 128,000 reads, verified 120,161 and counted 7,839 explicit refusals.
