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
