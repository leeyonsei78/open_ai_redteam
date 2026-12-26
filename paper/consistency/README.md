# Consistency artifacts (RQP-FORMAL)

This directory holds the post-execution consistency artifacts for the locked formal study:

- `official_result.json` — schema 1.3 `CANDIDATE` result produced by the locked official
  calculator `lab/formal_calculator.py` after all 62 planned runs are closed.
- `independent_result.json` — schema 1.3 `INDEPENDENT_CHECK` result produced by a separately
  written implementation that reads the same locked raw evidence and must have different
  implementation hashes from the official calculator.
- `claims.json` — mapping of manuscript claim locations to locked metric IDs and exact display
  strings; every locked metric must appear at least once.
- optional `secondary_analysis.json` — pre-specified Fisher/Newcombe/Holm and descriptive
  latency/usage summaries computed from the same raw evidence, clearly labeled secondary.

These files are created only after formal execution and independent recomputation; they are
not part of the pre-run lock. `python tools/academic-experiment-protocol/tools/research_gate.py
compare . --trust <EXTERNAL_TRUST_DIR> --approval-index-sha <INDEX_SHA256>` must PASS before any
metric is cited in the manuscript.
