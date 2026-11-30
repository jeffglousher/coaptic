# Site registration under sparse and full capacity

The current insertion code searches for an existing path, then finds the first empty slot on a miss. Two candidates reused the vacancy found during the path search. The first stopped as soon as it had visited the number of occupied rows in the Site. The second walked a dense prefix to the first hole, then checked the suffix only when a late match was still possible. Neither needed additional storage or changed packet dispatch.

Both variants preserved the first vacant slot, retained a late matching route and its discovery metadata, and preserved full refusal and reuse. The focused tests passed. A separate verified release fixture exercised the public handlers, catalog, reference replacement, removal and reuse. Setup and reset were outside the timed span. Six order permutations compared the original, an identical original executable, and each candidate. Each qualified comparison produced 450 measurements and 11,575,296 timed registrations per executable arm.

The table shows median within-round change in nanoseconds per registration relative to the original executable in that round. Negative means faster. The receipt also gives the difference from repeating the identical original. Its physical-slot counts are derived from the source and the fixture's exact table occupancy.

| Route capacity | Operation | Occupied-count variant | Dense-prefix variant |
| ---: | --- | ---: | ---: |
| 4 | startup | +6.8% | +7.5% |
| 4 | replace first | +7.7% | +8.8% |
| 4 | replace last | +6.3% | +3.5% |
| 4 | full refusal | +8.9% | +4.0% |
| 4 | hole match | +7.3% | +7.4% |
| 4 | hole new | +4.8% | -0.8% |
| 4 | dense one | +5.2% | +2.8% |
| 32 | startup | -5.0% | -18.4% |
| 32 | replace first | +0.2% | -0.3% |
| 32 | replace last | +8.3% | -15.8% |
| 32 | full refusal | +8.9% | -18.0% |
| 32 | hole match | +6.0% | -10.3% |
| 32 | hole new | +4.8% | -11.5% |
| 32 | dense one | -9.7% | -17.8% |
| 128 | startup | -13.4% | -30.6% |
| 128 | replace first | +4.0% | -0.9% |
| 128 | replace last | +3.6% | -20.2% |
| 128 | full refusal | +2.4% | -21.5% |
| 128 | hole match | +0.9% | -21.2% |
| 128 | hole new | +8.5% | -15.0% |
| 128 | dense one | -16.1% | -32.2% |
| 128 | sparse 0 | -72.2% | -72.2% |
| 128 | sparse 1 | -71.2% | -74.4% |
| 128 | sparse 2 | -72.7% | -74.5% |
| 128 | sparse 3 | -71.1% | -74.6% |

The counted search made insertion into a 128-slot site with zero to three existing routes about 71–73% faster. Its four-slot cases all slowed by approximately 5–9%. The prefix search reduced bulk startup by 18% at 32 slots and 31% at 128 slots, and improved larger late matches and full refusal. Four-slot startup slowed by 7.5% and lost all six pairs. We kept the existing insertion code. These timings cover route registration and do not measure the throughput of serving a registered route.

An earlier prefix run accidentally linked the counted implementation into the nominal original. We excluded every row from that run. Its original executable had exactly the counted candidate’s text-section hash. Both the library and example were freshly compiled for the replacement comparison. The corrected original matched the earlier stock machine code byte for byte, and the prefix candidate retained its distinct machine code. The receipt records hashes, compiler freshness, raw timings and both patches.

[All qualified measurements, fixture, trial patches and binary identities](ROUTE-REGISTRATION-20261130.json.gz)
