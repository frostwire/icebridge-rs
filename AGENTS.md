# Working on icebridge-rs

Read first: `skills/icebridge-rs/SKILL.md` (the project layer), then `skills/rust-engineer/SKILL.md`;
load `rust-fuzzing`, `rust-concurrency-patterns`, `rust-performance-reviewer` and
`rust-criterion-benchmarking` as the work needs them. See `skills/README.md`.

## Rules that bite

1. The Java implementation in `frostwire/frostwire` (`common/src/main/java/com/frostwire/search/relay`)
   is the authority for behaviour; the white paper in `docs/whitepaper` there documents it. Change
   neither without the maintainer. A module is done when it reproduces `spec/vectors`.
2. The core is sans-IO: no sockets, threads, clocks or RNG reads inside it. No polling; timers only
   while something awaits an acknowledgement.
3. No `#[cfg(test)]` in `src/`. Tests live in `tests/`. Every parser of untrusted bytes has a fuzz
   target, and every crash a regression test. Library code never panics on input.
4. New dependency => justify it in `DEPENDENCIES.md` with the size delta.
5. Gates before every commit: `./tools/gates.sh` (fmt, clippy -D warnings including the fuzz
   workspace, tests, coverage floor).
6. Commit granularly, `git add` explicit paths, end every commit message with the attribution lines
   the session was given. Never force-push, delete remote branches, or move release tags unasked.
7. Commit titles and changelog lines never name adult sites; describe the kind or the mechanism.
