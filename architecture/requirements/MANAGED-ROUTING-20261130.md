# Choosing a managed OSCORE context

Coaptic previously walked the association table twice on managed ingress. It searched for a primary context, then searched for a recipient or response token. A primary context can occupy only slot zero. At `f4dc8f9` the server checks that slot directly and performs the existing full ambiguity check when the policy requires managed contexts. An application handler receiving a physical endpoint can also return the absent association immediately. Managed identities always have a nonzero generation. The change adds no persistent state.

## Authenticated managed reads

One native Linux process drove two real UDP sockets, an App client and an App server on the same physical core. It completed 226,800 authenticated 64-byte separate reads and verified 75,600 attempts for absent recipients produced no output. Successful reads included both empty ACKs and the recipient-specific plaintext. The table reports medians across six orders. Each change compares the candidate with the average of two launches of the previous executable in that order. The spread is the median absolute difference between those identical launches.

| Managed case | Change in server ingress time | Identical spread | Change in whole exchange | Identical spread |
|---|---:|---:|---:|---:|
| One slot, matching recipient | −114 ns | 51 ns | −116 ns | 42 ns |
| 32 slots, last recipient | −64 ns | 23 ns | +15 ns | 63 ns |
| 32 slots, absent recipient | −52 ns | 33 ns | −157 ns | 197 ns |
| 32 slots with holes and reuse | −94 ns | 38 ns | −64 ns | 97 ns |

Server ingress spans receive, routing, authentication and response handling in one server poll. Most whole exchanges moved within the identical-run spread. The absent case exercises rejection and cancellation. The process clock covers both roles in this experiment. [All twelve managed cells, source hashes and correctness checks](MANAGED-ROUTING-INGRESS-20261130.json.gz)

The regression exercises both builder orders for a primary context plus managed policy, refusal to mix contexts, a wrong recipient, a correct primary request with no managed identity, an installed managed identity, and rejection of protected and unprotected ingress after removal. Existing tests cover two associations sharing a physical endpoint and token, checkpoint failure, replay and post-revocation reuse. Windows passed 1,746 all-feature and 1,074 default-disabled tests, with one ignored in each. Both strict all-target Clippy configurations passed. [Native builder and refusal check](MANAGED-ROUTING-POLICY-20261130.json.gz) · [Full Windows gates](MANAGED-ROUTING-CHECKS-20261130.json)

## Ordinary reads against libcoap on Linux

The comparison ran 550,400 verified reads. Coaptic, a previous Coaptic server, an identical repeat, and stock libcoap served the same frozen client in turn. The client and server ran in separate processes on distinct physical cores. The single-association OSCORE fixture uses the primary context. Twelve wire checks at each end of the campaign checked both ACKs. The timed windows counted 2,483,200 datagrams each way, 122 late pacing periods and zero dropped starts.

Read each pair as **Coaptic / libcoap**. The 800/s rows show cost at fixed offered throughput. Capacity rows show how many full reads each server completed per second. CPU is scheduled worker time per verified read. The underlying receipt also gives both process clocks and run-queue delay. RSS is resident process memory.

| Bytes | Security | Load | Reads/s | Server CPU µs | Client CPU µs | p50 µs | p99 µs | Server RSS MiB | Client RSS MiB |
|---:|---|---|---:|---:|---:|---:|---:|---:|---:|
| 64 | unprotected | 800/s | 800 / 800 | 41.4 / 41.6 | 54.3 / 54.7 | 43.7 / 43.7 | 100.9 / 89.9 | 3.37 / 2.60 | 2.82 / 2.82 |
| 64 | unprotected | capacity | 45,062 / 37,009 | 19.2 / 24.9 | 22.3 / 27.0 | 22.4 / 26.4 | 35.4 / 40.7 | 3.26 / 2.68 | 2.84 / 2.85 |
| 64 | OSCORE | 800/s | 800 / 800 | 42.7 / 46.4 | 58.7 / 60.6 | 45.9 / 50.1 | 99.5 / 98.9 | 3.26 / 2.88 | 2.82 / 2.90 |
| 64 | OSCORE | capacity | 42,889 / 35,793 | 21.3 / 25.7 | 23.5 / 27.9 | 23.5 / 26.7 | 39.5 / 44.6 | 3.30 / 2.78 | 2.89 / 2.88 |
| 4096 | unprotected | 800/s | 800 / 800 | 126.9 / 142.5 | 151.1 / 164.2 | 136.0 / 153.0 | 224.7 / 228.7 | 3.34 / 2.71 | 2.81 / 2.86 |
| 4096 | unprotected | capacity | 13,605 / 12,077 | 66.9 / 77.2 | 74.1 / 83.6 | 71.6 / 77.4 | 114.8 / 126.0 | 3.29 / 2.56 | 2.88 / 2.90 |
| 4096 | OSCORE | 800/s | 800 / 800 | 142.9 / 158.5 | 174.0 / 189.3 | 162.7 / 181.7 | 250.6 / 263.5 | 3.28 / 2.80 | 2.85 / 2.80 |
| 4096 | OSCORE | capacity | 13,006 / 10,902 | 67.7 / 81.1 | 76.9 / 91.7 | 75.0 / 89.7 | 102.8 / 129.1 | 3.33 / 2.74 | 2.88 / 2.80 |

Coaptic had higher median throughput at capacity in all four workloads. The paired median lead ranged from 1,812 to 4,029 reads/s. Individual pairs favored Coaptic in three of four small unprotected, four of four small OSCORE, two of four large unprotected and three of four large OSCORE trials. Libcoap used less resident memory in every pair. On small paced unprotected reads, p99 favored libcoap in three of four rounds by a paired median of 11.1 µs.

Relative to previous Coaptic, all four capacity throughput differences stayed within the variation between identical launches. The small unprotected capacity p99 rose 1.42 µs against 0.63 µs identical spread, with the candidate above both controls in two of four rounds. At 4 KiB unprotected and 800/s, scheduled server CPU fell 1.91 µs/read against 0.50 µs identical spread.

The Linux baseline ELF reproduced the prior Observe build at `5928a890`. The treatment reproduced the executable source of `f4dc8f9` with two lines of comment differences and test-only additions. It has ELF digest `0bb9d53c`. Both 50% historical Windows server CPU goals remain open. [Linux windows, paired repeats and binary identities](MANAGED-ROUTING-LINUX-20261130.json.gz)
