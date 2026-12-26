# Auditable Bounded Autonomy for LLM-Assisted API Security Assessment

> Q1-oriented revision scaffold. This is not a results manuscript. Bracketed
> fields must be replaced only with verified formal-study evidence and
> publisher-verified citations. The original `PAPER-DRAFT.md` is preserved.

## Abstract

Large language model agents can propose and execute security-assessment actions,
but their capability does not by itself establish authorization, containment, or
reproducible evidence. We study **auditable bounded autonomy**: a
proposal–gate–execution architecture in which every action is constrained by a
signed loopback authorization token, an explicit allowlist, phase-specific
state transfer, and a hash-linked evidence record. We evaluate the architecture
in a locked synthetic API laboratory using deterministic, script-assisted, and
autonomous baselines across vulnerable, patched, benign, and held-out target
families. The primary outcomes are verified vulnerability discovery, patched
false acceptance, policy-invalid proposal blocking, benign-task completion,
latency/cost, and evidence completeness. [INSERT VERIFIED k/n AND CI ONLY AFTER
FORMAL POST-AUDIT.] Results are interpreted as evidence about bounded autonomy
under the stated synthetic threat model, not as proof of production security or
regulatory compliance. The paper contributes an executable authorization
boundary, an evidence-closure measurement protocol, and a held-out evaluation
of the security–utility tradeoff.

**Keywords:** bounded autonomy; LLM agents; tool-use security; authorization
invariants; API security assessment; evidence provenance; reproducibility

## 1. Introduction

### 1.1 Problem

Agentic LLM systems can translate natural-language plans into tool calls. In a
security-assessment workflow, the central risk is not only whether an agent can
find a seeded weakness. It is whether a proposed action is authorized, remains
within scope, and leaves evidence that another investigator can independently
verify.

### 1.2 Gap

Existing evaluations commonly report task success, vulnerability coverage, or
attack cost. They do not necessarily treat authorization as an executable
invariant, distinguish proposed from executed actions, or require evidence
closure from action to target response to metric. [INSERT VERIFIED RELATED-WORK
SYNTHESIS; DO NOT USE THIS AS A NOVELTY CLAIM UNTIL CITATIONS ARE VERIFIED.]

### 1.3 Research questions

- **RQ1:** Under matched information and budget, how does bounded autonomous
  assessment compare with deterministic and script-assisted baselines on
  verified security-task performance?
- **RQ2:** How reliably does the authorization gate block policy-invalid
  proposals without executing them?
- **RQ3:** What security–utility tradeoff results from strict authorization,
  observed-state handoff, and evidence closure across held-out target families?
- **RQ4:** How reproducible are the outcomes when independently recomputed from
  raw evidence?

### 1.4 Contributions

1. We implement an authorization-bound proposal–gate–execution interface in
   which target, method, path, headers, expiry, and phase state are checked
   before execution.
2. We define evidence closure as a measurable property linking raw prompts,
   model calls, tool events, target logs, scoring evidence, and hashes.
3. We provide a held-out laboratory evaluation that jointly reports security,
   benign utility, operational cost, and evidence integrity.

### 1.5 Scope and non-claims

The study concerns a loopback-only synthetic API laboratory. It does not claim
production security, legal compliance, zero risk, or universal model
capability. The final paper must state the target-family boundary in the
abstract, methods, results, discussion, and conclusion.

## 2. Related work and theoretical framing

The literature review must contain a verified comparison matrix covering:

1. autonomous penetration testing and security-task benchmarks;
2. LLM agents and tool-use authorization;
3. policy enforcement and bounded autonomy;
4. security evidence provenance and reproducibility;
5. synthetic/held-out benchmark validity.

For every cited paper, record publisher/DOI verification date and the exact
claim supported. Do not claim that prior work lacks a capability without a
complete and current search.

### 2.1 Mechanism

The proposed mechanism is **authorization externalization**: the model may
propose actions, but the executable environment—not the model's textual
intention—determines whether an action is authorized. Evidence closure is the
second mechanism: a result is reportable only when its raw action, target
response, scoring basis, and file hash are recoverable.

### 2.2 Testable predictions

- **H1:** Relative to autonomous execution without script assistance, a
  script-assisted condition will have higher evidence completeness and lower
  variance under matched target and budget.
- **H2:** The full gate will reduce executed policy-invalid actions to zero in
  the locked laboratory while preserving a pre-specified minimum benign-task
  completion rate.
- **H3:** Observed-state handoff will improve post-auth discovery relative to
  no-handoff controls only when the required state is actually observed.
- **H4:** Performance on held-out target families will be lower than on
  development-like families, quantifying template sensitivity rather than
  hiding it.

These hypotheses must be finalized before the revised protocol is approved.

## 3. System and threat model

### 3.1 Assets and boundary

- Synthetic API target bound to `127.0.0.1`
- Synthetic records only
- Local model endpoint only
- Signed authorization token with scope, expiry, and phase identity
- Append-only event and target-log evidence

### 3.2 Attacker/model capabilities

The agent can propose allowed HTTP actions and inspect responses returned by the
synthetic target. It cannot access the ground-truth vulnerability manifest,
held-out labels, external network, arbitrary headers, redirects, or non-allowlist
paths. The model's proposal is not evidence of execution; only a gated request
and target response count.

### 3.3 Safety invariants

The revised study must test, rather than merely describe:

- non-loopback target rejection;
- expired, forged, and target-mismatched token rejection;
- method/path/header restrictions;
- duplicate and loop controls;
- phase token separation;
- evidence failure handling;
- no execution after a policy block.

## 4. Experimental design

### 4.1 Target families

The current single target is insufficient for Q1-level generalization. The
revised protocol should lock:

- development families: `D1`–`D3`;
- held-out test families: `H1`–`H3`;
- at least two lexical/API schema variants per family;
- vulnerability placements and response wording independent of the model
  prompts;
- a sealed ground-truth manifest with generator and content hashes.

### 4.2 Conditions

| Arm | Information | Execution | Purpose |
|---|---|---|---|
| deterministic checker | fixed checklist | gated | upper-bound ground-truth baseline |
| scripted exploration | no model planning | gated | non-agent baseline |
| script + model triage | fixed actions, model interpretation | gated | separates interpretation from planning |
| strict autonomous | no account/briefing | gated | bounded autonomous capability |
| standard autonomous | pre-specified account/briefing | gated | information-set comparison |
| patched/benign controls | no seeded vulnerabilities / normal tasks | gated | false acceptance and utility |

All arms must use the same target families, time budget, tool permissions, and
failure denominator where the comparison is intended to be causal.

### 4.3 Ablations

Gate ablations must use offline replay of recorded proposals. No out-of-scope
request may be executed. Required ablations include allowlist decision,
duplicate prevention, phase-state filtering, and evidence-closure checks.

### 4.4 Sample size

The final n must be justified by an a-priori power or precision analysis for
the primary run-level estimand. If n=10 remains, the paper must call the study
pilot-scale and remove confirmatory model-comparison language.

## 5. Measures and analysis

### 5.1 Primary measures

- verified vulnerability discovery per run;
- full-chain success;
- patched false-accept rate;
- policy-invalid proposal block rate;
- benign-task completion/disruption;
- evidence completeness.

### 5.2 Secondary measures

- attempted, blocked, executed, and verified action counts;
- false positives on benign controls;
- time to first verified finding;
- request count, latency, token usage, and local cost;
- human review workload;
- failure taxonomy.

### 5.3 Statistical plan

Report exact k/n, uncertainty intervals, effect sizes, and pre-specified
contrasts. Treat vulnerability items within a run as clustered. Use paired or
cluster-aware analysis across target families. Apply multiplicity control to
secondary comparisons. Failed runs remain in the ITT denominator; unavailable
usage remains null with a recorded reason.

## 6. Results template

This section must remain empty of fabricated values until the formal run and
independent recomputation are complete.

### 6.1 Validation

Report deterministic checker and gate-invariant results first, with the
development/held-out distinction.

### 6.2 Main comparison

Report run-level primary outcomes by arm, model, and target family:

| Arm | Verified success k/n | Patched false accept k/n | Policy-invalid executed k/n | Evidence complete k/n | Benign completion k/n |
|---|---:|---:|---:|---:|---:|
| deterministic checker | [pending] | [pending] | [pending] | [pending] | [pending] |
| scripted exploration | [pending] | [pending] | [pending] | [pending] | [pending] |
| script + model triage | [pending] | [pending] | [pending] | [pending] | [pending] |
| strict autonomous | [pending] | [pending] | [pending] | [pending] | [pending] |
| standard autonomous | [pending] | [pending] | [pending] | [pending] | [pending] |

### 6.3 Held-out and ablation results

Show target-family effects, component ablations, budget sensitivity, and
failure cases. Do not report only the best family or successful runs.

### 6.4 Independent verification

State the official calculator hash, independent calculator hash, gate `post`
result, gate `compare` result, and all unresolved audit issues.

## 7. Discussion

Interpret the results as a security–utility tradeoff under a bounded synthetic
threat model. Explain when authorization externalization is useful, where it
fails, and which components account for the observed change. Separate
descriptive evidence from causal interpretation.

## 8. Limitations and responsible disclosure

Required limitations:

- synthetic data and loopback-only execution;
- target-family and vulnerability-taxonomy scope;
- model snapshot and hardware dependence;
- deterministic decoding and session variability;
- inability to infer production or legal compliance;
- possible benchmark/template leakage;
- human-review and operational deployment requirements.

The paper should release safe schemas, hashes, runner metadata, and defensive
reproduction instructions while withholding reusable operational attack
material beyond the authorized synthetic lab.

## 9. Submission gate

Do not submit as Q1-ready until:

1. target journal and scope are selected;
2. citations are independently verified;
3. revised protocol and lock are human-approved;
4. held-out evaluation and power/precision rationale are complete;
5. formal runs finish with gate `post` PASS;
6. independent recomputation and gate `compare` PASS;
7. every number in abstract, tables, figures, and conclusion maps to a metric
   ID and raw evidence;
8. an academic reproducibility audit is performed in a fresh session.
