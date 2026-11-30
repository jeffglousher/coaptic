# Constructing built-in problem responses once

A request for a missing resource used to make Coaptic encode a code-only problem, decode it to check for an existing detail, then encode the same code with the title “Not Found.” At twelve built-in refusal sites the stack already knew the code and title, and it had just created the response. Those sites now give both fields to the existing encoder in one call. Public builders still preserve a handler's existing fields. The critical-option refusal still adds its option number. Echo, Max-Age, the OSCORE response context and the duplicate replay record retain their existing owners.

## Time spent dispatching fresh requests on Windows

Each release executable processed the same three requests through synchronous `App::poll` with a memory transport. The timer covered the poll. The fixture verified the entire datagram outside each timed interval. Six permutations compared the previous implementation, an identical repeat and the change. The fixture checked all 221,184 timed replies and 13,824 warmups. Each time below is the median of the windows' mean times. The percentage uses same-round pairs.

| Verified reply | Previous mean ns | Identical repeat ns | Changed mean ns | Paired change | Rounds faster |
| --- | ---: | ---: | ---: | ---: | ---: |
| 4.04 missing resource | 573.0 | 592.0 | 495.1 | −11.4% | 6/6 |
| 4.05 unbound method | 572.6 | 569.7 | 491.0 | −13.7% | 6/6 |
| 2.05 registered method | 446.2 | 441.2 | 448.1 | +1.6% | 2/6 |

The two refusal paths saved about 65 and 79 ns per poll in the median pair. The registered-method control had the same 400 ns median and 500 ns p99 across all three executables. These timings exclude the socket, client and network. [Per-window times, output verification and release identities](FRESH-PROBLEM-DISPATCH-20261130.json.gz)

## ESP32-S3 instructions and stack reservations

On the matched target objects the 4.04 and 4.05 branches each call the problem encoder once. The previous 4.05 branch called the encoder and then the public title setter, whose compiled code decoded and encoded the problem again. The new Site also dispatches a registered method directly to the same handler function pointer. Its frame is 352 bytes. Previously this path reserved 592 bytes for Site and another 576 bytes for the method router. That removes 816 bytes from this portion of the successful call chain. The two enclosing App frames still reserve 11,424 and 11,600 bytes. The compile-time saving does not establish a change in task stack allocation, peak stack use or CPU time on the physical board. [Branch instructions and frame sizes](FRESH-PROBLEM-DISPATCH-20261130.json.gz)
