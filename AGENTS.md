# Working on Coaptic

**Start here (humans and agents):**
- [PLAN.md](PLAN.md) — current status, merged baseline, and next unblocked work.
- [DEVELOPMENT.md](DEVELOPMENT.md) — Rust/Power-of-Ten rules, verification commands, and handoff protocol.
- [architecture/ASYNC-RUNTIMES.md](architecture/ASYNC-RUNTIMES.md) — runtime neutrality and peer comparison rules.
- [coaptic-validation](https://github.com/jeffglousher/coaptic-validation) — independent peers, benchmarks and verdicts (this repo owns the library, adapters, examples and core tests).

## Deliver

- **Own the next unblocked task:** verify current source and requirements first. Finish code and integration before expanding diagnostics or qualification unless requested.
- **Batch and verify:** work in coherent batches, run checks that can catch faults in the change, reuse valid evidence, and continue to the next unblocked batch in the same run. A merged PR is a checkpoint, not a stopping rule.
- **Keep moving during waits:** run independent work during builds and reviews. A hardware action or approval blocks only the work that needs it.
- **Land cleanly:** fix review findings, merge authorized changes to `main` by **squash only**, and clean settled branches/worktrees. Hosted CI is advisory during pre-release.
- **Report & hand off:** report what changed, what ran, and what remains; ask for an exact human action only when it cannot be done autonomously. At meaningful batch boundaries, update the short status in [PLAN.md](PLAN.md) per [continuation and handoff](DEVELOPMENT.md#finish-a-batch-or-hand-off).

## Preserve the design

- **Executor-neutral core:** never add an executor, thread, socket or hidden queue to core. Use explicit platform adapters and distinguish working integrations from planned ones.
- **Pre-release direct updates:** change APIs/formats directly and update callers together; no compatibility shims, deprecations or version bumps unless requested.
- **Bounded, predictable memory:** allocate pools at startup and reuse them — no automatic growth. Reuse storage before adding buffers, enforce explicit capacity refusal and recovery, and keep whole-object and async-future ceilings. Count metadata, scratch, alignment, security, transport and runtime costs without double-counting. Start device comparisons with `SmallDevice`/`Constrained` and name all capacities.
- **Parse once, measure end to end:** count passes, lookups and bytes copied per request. Measure lookup/update cost and memory at realistic capacities, then verify end-to-end with source-verified builds (confirm the measured library/fixture rebuilt when switching snapshots in a shared Cargo target).
- **Security and honesty:** preserve authentication, protocol invariants, credentials, identity, NVS and unresolved effects. Missing history is never first use. Keep failures and limitations visible; never claim whole-RFC compliance, certification, or hardware qualification from software tests. Match equivalent service capabilities in peer comparisons without equating allocation strategies or silently changing capacities.

## Code, docs and hygiene

- Follow [Rust design guidance](DEVELOPMENT.md#rust-design-guidance) and [Power of Ten applied to Rust](DEVELOPMENT.md#power-of-ten-applied-to-rust); external style guides do not override project contracts.
- **Put each fact in one place:** API contracts in rustdoc, priorities in `PLAN.md`, actionable work in issues, user docs in `README.md`, decisions/invariants in comments.
- Call security-disabled operation **unprotected**; keep standard protocol terms. Read original RFCs in `knowledge/rfcs/` instead of copying wire specs.
- Reuse compatible build lanes; remove only settled, owned output with no active consumer. Keep private state out of this public repo. Tags, publication and outreach require separate authorization under [#132](https://github.com/jeffglousher/coaptic/issues/132).
