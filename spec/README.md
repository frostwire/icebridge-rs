# The specification

The protocol is specified by the IceBridge white paper, which lives with the reference
implementation in the FrostWire repository:

- <https://github.com/frostwire/frostwire/tree/master/docs/whitepaper> (the `.tex` is the source;
  `icebridge-whitepaper.md` is a readable copy and `icebridge-whitepaper.pdf` the typeset one).

Sections 5 to 8 and Appendix A are the normative part for an implementer; Section 12.3 is the
compatibility checklist. **The Java code is the authority**: where the paper and the code differ,
the code wins and the paper is corrected (Appendix A.4 lists known cases).

`vectors/` holds machine-readable test vectors generated from the Java implementation. They are
the conformance suite: a Rust module is done when it reproduces the vectors byte for byte.
