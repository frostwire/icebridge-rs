# Skills

Agent skills for working in this repository. Each lives in `skills/<skill-id>/SKILL.md`.

| Skill | Use |
|---|---|
| [`rust-engineer`](rust-engineer/SKILL.md) | Writing, reviewing and fixing production Rust: the gate, types and enums, errors, docs, tests, review lens |
| [`rust-performance-reviewer`](rust-performance-reviewer/SKILL.md) | Rust performance review (Abseil Performance Hints): allocations, layout, containers |
| [`rust-concurrency-patterns`](rust-concurrency-patterns/SKILL.md) | Shared state, lock choice, locks and `.await`, write batching |
| [`rust-criterion-benchmarking`](rust-criterion-benchmarking/SKILL.md) | Writing, running and reading Criterion benchmarks |
| [`rust-fuzzing`](rust-fuzzing/SKILL.md) | cargo-fuzz targets that assert invariants, corpus and crash handling, regression tests |
| [`engineering-pipeline`](engineering-pipeline/SKILL.md) | MentisDB's release pipeline (parallel workstreams, gates, benchmarks, two independent reviews, docs, publish, audit): the template for ours |
| [`cookbook-as-test`](cookbook-as-test/SKILL.md) | Keeping documentation examples compiling and true: every example is extracted and run as a test |

These are verbatim copies of the maintainer's shared skill set (the Rust skills as used by
TokenMon, the pipeline skills as used by MentisDB). They are refreshed by copying the folders over and are never edited here.

## Project skills

Written for this repository and edited here.

| Skill | Use |
|---|---|
| [`icebridge-rs`](icebridge-rs/SKILL.md) | The protocol-contract rule (Java is the authority, vectors are the conformance suite), sans-IO and no-polling design rules, layout, the gate, fuzzing, device measurement, dependencies, and how agents commit and hand off |
