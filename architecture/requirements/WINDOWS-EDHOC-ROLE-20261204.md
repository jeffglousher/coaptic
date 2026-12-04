# Windows CPU for fresh EDHOC establishment

On Windows loopback, the current responder used 656 µs of process CPU and the initiator 763 µs per authenticated session at the window medians. The current responder's cycle change was smaller than the variation between two launches of the original executable. This study accounts for fresh establishment separately from reads using an established OSCORE context.

| Per established session | Original | Current | Original repeat | Paired change | Identical-launch spread |
| --- | ---: | ---: | ---: | ---: | ---: |
| Responder CPU, µs | 679.02 | 656.13 | 640.87 | −57.22 | 53.41 |
| Initiator CPU, µs | 732.42 | 762.94 | 762.94 | +41.96 | 53.41 |
| Responder cycles | 2,359,561 | 2,352,206 | 2,353,319 | −2,208 | 16,185 |
| Initiator cycles | 2,452,759 | 2,451,474 | 2,449,484 | +8,231 | 7,396 |

Both roles came from the same build in each window. Six rounds ran all orders of original `b8f44fa`, current `ab75508` and the same original executable. Each window measured 1,024 sessions after eight warmups. Paired change is the median difference from the two original launches' mean in each round. Spread is the median absolute difference between those launches. Each responder window accumulated at least 36 Windows process CPU ticks and each initiator window at least 41. The current responder's CPU was below both controls in three of six rounds.

The harness created UDP sockets before measurement, then used the public CoAP provisioner and fresh OS entropy for each handshake. On each side it verified the pinned peer principal, exactly two transmitted and two received datagrams, and agreement of the exported sender/recipient keys and common IV. Roles used separate processes and IPv4 loopback. Verification ran inside the measured interval. All 18,432 measured sessions passed, with 36,864 datagrams per direction. This measures sequential successful establishment between known endpoints. The receipt contains the source, build identities, binary hashes and role counters. [Per-window measurements and reproducible fixture](WINDOWS-EDHOC-ROLE-20261204.json.gz)
