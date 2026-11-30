# Working on icebridge-rs

- The Java implementation in `frostwire/frostwire` (`common/src/main/java/com/frostwire/search/relay`)
  is the authority for behaviour; the white paper in `docs/whitepaper` there documents it. Change
  neither without the maintainer.
- Tests live in `tests/`, not inline in `src/`. Every parser of untrusted bytes has a fuzz target.
- Gates before a commit: `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`,
  `cargo test`.
- Commit titles and changelog lines never name adult sites; describe the kind or the mechanism.
- End every commit message with the attribution lines given by the session.
