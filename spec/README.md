# The specification

The protocol is specified by the IceBridge white paper, which lives with the reference
implementation in the FrostWire repository:

- [`icebridge-whitepaper.pdf`](https://github.com/frostwire/frostwire/blob/master/docs/whitepaper/icebridge-whitepaper.pdf): the typeset paper.
- [`icebridge-whitepaper.md`](https://github.com/frostwire/frostwire/blob/master/docs/whitepaper/icebridge-whitepaper.md): a readable copy for GitHub.
- [`icebridge-whitepaper.tex`](https://github.com/frostwire/frostwire/blob/master/docs/whitepaper/icebridge-whitepaper.tex): the source of truth; fixes go here.

Sections 5 to 8 and Appendix A are the normative part for an implementer; Section 12.3 is the
compatibility checklist. **The Java code is the authority**: where the paper and the code differ,
the code wins and the paper is corrected (Appendix A.4 lists known cases).

`vectors/` holds machine-readable test vectors generated from the Java implementation. They are
the conformance suite: a Rust module is done when it reproduces the vectors byte for byte.
