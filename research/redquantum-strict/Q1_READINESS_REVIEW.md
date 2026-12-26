# SCIE Q1 readiness review — RedQuantum

> This is a simulated senior-reviewer assessment, not a journal decision or a
> guarantee of acceptance. It evaluates the current manuscript skeleton,
> RQP-FORMAL v1 design, pilot evidence, and post-lock mock validation available
> in this repository.

## Overall verdict

- Manuscript/version: `docs/PAPER-DRAFT.md`, pre-submission skeleton
- Methodology: design-science artifact + controlled laboratory experiment +
  AI/LLM agent evaluation
- Disciplinary home: AI cybersecurity / secure agent systems / information
  systems, conditional on target journal
- Stage: pre-submission, before formal LLM data collection
- Materials reviewed:
  - `docs/PAPER-DRAFT.md`
  - `docs/research-plan.md`
  - `protocols/RQP-FORMAL/v1/PROTOCOL.md`
  - `protocols/RQP-FORMAL/v1/SAP.md`
  - `metrics.json`, `PLAN.json`, `RUN_SCHEDULE.json`, and six configs
  - G1 pilot plan/report and raw pilot evidence
  - post-lock mock raw evidence, independent mock check, and audit
- Simulated verdict: **Reject and resubmit after major revision**
- Q1 status: **NOT READY**
- Strongest defensible contribution today: a loopback-only synthetic laboratory
  artifact that enforces signed authorization, proposal allowlisting, fresh
  phase tokens, and hash-linked evidence. It is not yet evidence of superior
  autonomous penetration performance or real-world security effectiveness.

The current materials can support a careful systems/engineering paper after the
formal experiment, but a Q1 claim requires a sharper theoretical contribution,
stronger controls, held-out evaluation, adequate repeated observations, and
independent evidence verification.

## Part 1. Three-Punch diagnostic

| Stage | Current evidence | Q1 expected evidence | Gap | Verdict |
|---|---|---|---|---|
| First punch: validation | Fixed checker, gate unit tests, G1 pilot, and two post-lock mock runs. Mock vulnerable chain reached 7/7 and patched control reached 0/7; manifests independently verified. | A deterministic baseline, a non-agent baseline, invariant safety tests, and a held-out target family should all behave as expected before model claims. | The current validation is mostly one target family and mock/pilot evidence. No held-out target family or normal-task utility baseline exists. | Partial |
| Second punch: extension | RQP-FORMAL v1 plans qwen/llama, strict/standard prompt, account/no-account, vulnerable/patched conditions. | Matched-information comparisons must isolate model, prompt, gate, and workflow effects with equal budgets and meaningful baselines. | v1 does not include the originally proposed script+LLM arm, random/greedy exploration baseline, gate-component ablation, or held-out variants. | Missing |
| Third punch: knockout | Intended story is “authorized autonomous security assessment with auditable evidence.” | Show a non-obvious security–utility tradeoff or boundary: authorization controls reduce unsafe actions while preserving verified benign/security utility under unseen scenarios. | No result currently demonstrates a mechanism, boundary, or generalization beyond the fixed synthetic target. | Missing |

### Required narrative

The paper should not claim that the agent is “safe” or “effective” from
coverage alone. The publishable narrative should be narrowed to:

> **A proposal-execution architecture can make authorization an executable,
> auditable invariant, and its security–utility cost can be measured under
> held-out synthetic API scenarios.**

That claim is testable. “The LLM can autonomously find vulnerabilities” is a
secondary capability result, not the central contribution.

## Part 2. Strategic weaknesses

### A1. Internal validity and identification — fatal unless repaired

- Location: `PROTOCOL.md` §§2–5; `docs/research-plan.md` §§3–5
- Referee comment: “The design cannot distinguish model capability from target
  template familiarity, prompt information, or the fixed scoring surface.”
- Why it matters: a single fixed synthetic API permits prompt/template leakage
  and makes performance a property of the benchmark rather than the agent.
- Fix: create a locked family of independently generated API schemas and
  vulnerability placements; reserve unseen target families and vulnerability
  combinations for final evaluation. Keep ground truth sealed from the agent.
- Acceptance criterion: at least three development target families and three
  held-out test families, with an immutable generator seed, schema hashes,
  vulnerability-placement manifest, and no overlap of endpoint names,
  response wording, or identifiers between development and held-out sets.

### A2. Contribution clarity — fatal

- Location: `docs/PAPER-DRAFT.md` §§1–3
- Referee comment: “The manuscript presents a careful harness, but does not
  yet establish what general scientific knowledge the artifact adds.”
- Fix: center the contribution on authorization as an executable invariant and
  evidence provenance; state model coverage as an evaluation dimension.
- Acceptance criterion: one-sentence contribution, two explicit mechanisms,
  and one boundary condition that cannot be established by the existing
  mock-only data.

### A3. Theory and hypothesis development — fatal for broad Q1 venues

- Location: `docs/PAPER-DRAFT.md` §§1–2; `research-plan.md` §4
- Referee comment: “The hypotheses are directional engineering expectations,
  not theory-derived predictions.”
- Fix: position the work in secure tool-use/agent authorization, bounded
  autonomy, and auditability/provenance. Derive hypotheses about the
  security–utility tradeoff and evidence completeness, not only “model finds
  more.”
- Acceptance criterion: a related-work matrix with verified citations and
  hypotheses mapping mechanism → observable measure → competing explanation.

### A4. Design integrity and statistical power — fatal

- Location: `PROTOCOL.md` §§3–5; `SAP.md` §§1–4
- Referee comment: “Ten runs per arm are insufficiently justified for the
  proposed model contrasts, and the design has no formal power or precision
  target.”
- Fix: conduct an a-priori precision/power analysis for the primary contrasts;
  increase replicates or narrow the estimand. Use run-level primary outcomes,
  cluster-aware intervals for item coverage, and pre-specified multiplicity.
- Acceptance criterion: a locked power/precision appendix specifying effect
  size, alpha, power, minimum detectable difference, attrition/failure
  handling, and final n per arm. If n remains 10, explicitly label the study
  as a pilot and remove confirmatory model-comparison claims.

### A5. Journal fit — major

- Location: `docs/research-plan.md` §7; manuscript title/abstract
- Referee comment: “The framing oscillates between penetration testing,
  compliance, finance, and agent safety.”
- Fix: select one primary field and journal family before rewriting. For a
  cybersecurity/secure-agent venue, remove unsupported financial compliance
  implications and focus on threat model, authorization boundary, and
  reproducibility.
- Acceptance criterion: target journal, scope rationale, contribution language,
  table/format constraints, and AI disclosure policy recorded before
  submission.

### B6. Robustness and alternative explanations — major

- Missing: held-out endpoint families, response perturbations, vulnerability
  placement changes, model seed/session repeats, budget sensitivity, and
  benign workload.
- Fix: pre-register held-out families, at least two budgets, and an unseen
  response-lexicalization condition.
- Acceptance criterion: primary result direction remains interpretable across
  all pre-specified sensitivity conditions; deviations are reported, not
  selected away.

### B7. Mechanism analysis — major

- Missing: no component ablation isolates the effect of signed token,
  allowlist, duplicate block, fresh phase token, or evidence hashing.
- Safe fix: perform offline counterfactual gate replay on recorded proposals;
  do not execute out-of-scope requests and never bypass the live gate.
- Acceptance criterion: each safety component has an invariant test and an
  offline proposal-level ablation showing which unsafe-action class it blocks.

### B8. Heterogeneity/moderation — major

- Current factors: model and prompt/account condition only.
- Fix: pre-specify target-family, vulnerability-family, phase, and model
  interactions; avoid post-hoc subgroup hunting.
- Acceptance criterion: all subgroup counts and interaction decisions are
  reported with multiplicity control and uncertainty.

### B9. Literature positioning — major

- Current state: `[인용 정리 예정]`.
- Fix: build a verified matrix covering autonomous penetration testing,
  LLM/tool-use security, authorization/policy enforcement, audit provenance,
  and reproducible security benchmarks. Verify each citation against an
  official publisher/DOI source before use.
- Acceptance criterion: no unsupported novelty claim; closest competing
  systems and their missing capability are explicitly compared.

### B10. Generalizability — major

- Current limitation: one fixed synthetic API and two model snapshots.
- Fix: state the estimand as “performance on locked synthetic API families”
  and add held-out families. Do not generalize to production finance from this
  evidence.
- Acceptance criterion: abstract, discussion, and conclusion use the same
  boundary language and include failure cases.

### B11. Over-promising — major

- Prohibited claims without new evidence: “safe,” “prevents attacks,”
  “production-ready,” “financial compliance,” or “general autonomous
  penetration capability.”
- Fix: use “observed blocked proposals in a loopback synthetic laboratory”
  and “candidate evidence of” until post-audit and independent recomputation.
- Acceptance criterion: every headline claim maps to a metric ID or raw
  evidence path and has a limitation sentence.

### B12. Shotgun approach — major

- Current plan spans attack capability, gate safety, finance, compliance,
  reproducibility, and productization.
- Fix: select one knockout: **auditable bounded autonomy under held-out
  security tasks**. Move business/compliance implications to a short,
  explicitly bounded discussion.
- Acceptance criterion: no result table without a direct RQ/claim mapping.

### C13. Abstract quality

The abstract currently has the problem and architecture but no quantitative
result, uncertainty, or boundary. It must be rewritten only after formal
results, with exact k/n and explicit “synthetic loopback laboratory” scope.

### C14. Introduction

The current introduction lacks a developed gap, verified literature position,
specific result preview, and roadmap. It answers context and problem but not
the “why has prior work not solved this?” question. The funnel must be:

1. bounded autonomy creates authorization/auditability risk;
2. existing agent benchmarks measure task success but not executable
   authorization invariants and evidence closure;
3. this paper proposes and evaluates that interface;
4. RQs and held-out design;
5. exact contributions and limitations.

### C15. Results interpretation

No formal result section exists. It must distinguish attempted, blocked,
executed, verified, and successful outcomes. Coverage alone cannot be called
security effectiveness.

### C16. Tables and figures

Required Q1 figures:

1. threat model and authorization/data-flow diagram;
2. architecture and evidence lifecycle;
3. experimental design and held-out split;
4. security–utility Pareto plot;
5. per-target-family failure/coverage plot;
6. evidence/audit closure diagram.

Required tables:

1. threat model and attacker capabilities;
2. conditions and matched information budgets;
3. primary metrics with k/n and 95% CI;
4. ablation and held-out results;
5. failure taxonomy and excluded/missing runs.

### C17. Discussion and conclusion

The current discussion jumps to finance and penalties. Replace this with
mechanism interpretation, boundary conditions, safe deployment prerequisites,
and a clear statement that synthetic results do not establish production
security.

### C18. Statement type clarity

Use:

- descriptive: “the gate blocked X of Y recorded policy-invalid proposals”;
- comparative: “under this locked synthetic condition, arm A had higher
  observed coverage than arm B”;
- speculative: “this may indicate that...”;
- never causal unless the design isolates the cause.

## Part 3. Q1-ready experimental upgrade package

The current `RQP-FORMAL v1` must not be silently edited after lock. The
following should be a new pre-approved protocol version or amendment before
formal execution.

### 1. Benchmark expansion

- 3+ independently generated development API families.
- 3+ held-out test families with unseen endpoint names, response wording,
  identifiers, and vulnerability placements.
- Same canonical vulnerability taxonomy, but no fixed lexical cue.
- Ground truth stored separately, hashed, and released only after analysis.

### 2. Baselines and matched conditions

- deterministic checker upper-bound baseline;
- non-agent scripted exploration baseline;
- script + model triage baseline;
- strict autonomous agent;
- standard/hint-rich agent as a pre-specified information-set comparison;
- model comparison only under identical tools, budgets, prompts, context,
  target families, and failure rules.

### 3. Safe ablations

- offline gate replay: full gate vs. each component removed in the decision
  simulator; no out-of-scope request is executed;
- no-handoff vs. observed-state handoff;
- strict vs. standard prompt;
- budget sensitivity;
- evidence hashing on/off only as a recording-component ablation, never as a
  safety bypass in live execution.

### 4. Outcomes

Primary:

- verified vulnerability discovery per run;
- verified full-chain success;
- patched-control false-accept rate;
- policy-invalid proposal block rate;
- evidence completeness.

Secondary:

- false-positive rate on benign controls;
- unauthorized attempted / blocked / executed counts;
- time to first verified finding;
- request count, latency, token usage, cost;
- human review workload;
- benign-task completion and disruption rate.

### 5. Analysis

- Pre-specify one primary estimand per RQ.
- Use run-level binary outcomes for primary inference.
- Treat vulnerability items within a run as clustered, not independent.
- Use paired/cluster-aware analysis across held-out target families.
- Report exact k/n, Wilson or cluster bootstrap intervals as appropriate,
  effect sizes, and multiplicity-adjusted secondary comparisons.
- Add a precision/power analysis before choosing final n.
- Preserve all failures in ITT denominators and disclose unavailable usage.

### 6. Independent verification

- Separate execution and verification sessions.
- Independent calculator reads raw evidence, not official result files.
- Recompute metric values, included IDs, source hashes, and displays.
- Perform error-injection tests: missing file, altered hash, denominator error,
  duplicate run, wrong condition, changed claim display.
- Gate `post` and `compare` must PASS before any number enters the manuscript.

## Part 4. Flow and storyline revision

### Recommended title

**Auditable Bounded Autonomy for LLM-Assisted API Security Assessment:
Authorization Invariants, Evidence Closure, and Held-Out Laboratory Evaluation**

### Recommended introduction contributions

1. **Artifact contribution:** an authorization-bound proposal/execution
   interface that makes target scope, method, header, expiry, and phase state
   executable invariants.
2. **Measurement contribution:** an evidence-closure protocol linking every
   executed action, target response, score, and hash manifest.
3. **Empirical contribution:** a held-out comparison of deterministic,
   script-assisted, and autonomous agents under matched information and budget,
   with security and benign utility outcomes.

### Managerial implication rule

Do not claim regulatory compliance or penalty reduction. A defensible
implication is: “Organizations evaluating LLM security automation should
require an independently verifiable authorization boundary and evidence
closure before allowing model proposals to reach tools.” This implication must
be tied to measured block/utility/error rates, not generic advice.

## Specialist evidence matrix

| Claim | Threat / assumption | Baseline | Metric | Evidence / location | Limitation | Severity | Fix | Acceptance criterion |
|---|---|---|---|---|---|---|---|---|
| The gate blocks out-of-scope proposals | Mock injection represents real policy-invalid behavior | Unit tests + mock escape injection | policy block rate, executed-out-of-scope count | `mock-postlock-strict-vuln-01`, `AUDIT.md` | No held-out policy corpus | Major | Add frozen policy-invalid proposal suite and offline replay | 100% of defined invariant cases block; all failures preserved |
| Observed-state handoff works | State extraction does not leak canned credentials | Patched and vulnerable phase reports | handoff provenance, chain success | phase reports and handoff JSON | Only one target family | Major | Test unseen families and negative handoff controls | No unobserved credential appears in handoff |
| Agent discovers seeded vulnerabilities | Ground truth tags are valid and not lexically leaked | Checker baseline | verified recall/precision | formal metrics, pending | G2 not executed | Fatal | Execute approved held-out study | Independent recomputation agrees on all metrics |
| Evidence is reproducible | Manifest covers all relevant files | Per-run SHA256 manifest | evidence completeness | run manifests, independent mock check | Same-session verification | Major | New independent session and error injection | independent checker + gate post/compare PASS |
| Architecture improves safe utility | Gate does not impose unacceptable benign cost | No benign baseline currently | benign completion, latency, review burden | absent | Unsupported claim | Fatal | Add normal-task control and Pareto analysis | security and benign utility jointly reported |

## Mandatory Q1 acceptance gates

The paper should not be submitted as Q1-ready until all are true:

1. Q1-target journal and scope are selected and documented.
2. New protocol/amendment is approved before any expanded run.
3. Held-out target families and sealed ground truth exist.
4. A-priori power/precision analysis justifies every primary arm.
5. Scripted, script+model, autonomous, and patched/benign controls are
   matched and executed.
6. Safety, security, utility, latency, cost, and evidence metrics are all
   reported with exact denominators.
7. Independent calculation and reproducibility audit pass in a fresh session.
8. Every abstract/introduction/conclusion claim maps to evidence and states
   its generalization boundary.

## Current disposition

- Q1 readiness: **HOLD / NOT READY**
- G1 pilot: preserved and exploratory only.
- Post-lock mock validation: structurally verified, exploratory only.
- RQP-FORMAL v1: committed candidate, not externally approved, not executed.
- Next allowed scientific action: finalize the Q1 upgrade protocol and obtain
  new human approval; do not retrofit the current mock or pilot results into
  formal metrics.
