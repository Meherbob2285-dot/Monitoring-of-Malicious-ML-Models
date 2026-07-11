# Critical Paper Reviews
**Theme: Automated Debugging, Repair or Monitoring of Malicious ML Models**
Meher — SUTD ISTD | Research Task 1

---

## Review 1: Malicious ML Model Detection by Learning Dynamic Behaviors (DynaHug)

### Context

The proliferation of pre-trained model (PTM) hubs like Hugging Face has created a
supply-chain security threat: adversaries upload pickle-serialised PyTorch models containing
malicious payloads that execute arbitrary code at load time. DynaHug addresses this by
moving away from static blacklisting (PickleScan, ModelScan) toward a dynamic,
ML-based anomaly detector. It executes each model inside a sandboxed Docker container,
traces all Linux system calls with `strace`, and trains a one-class SVM (OCSVM) on the
resulting frequency distribution of benign, task-specific models. At inference, any PTM
whose syscall profile deviates from the learned benign manifold is flagged as malicious.
Evaluated on over 25,000 PTMs, DynaHug achieves F1 up to 0.9963 and outperforms
the best static baseline by 44%.

### Strengths

**1. The anomaly-detection reframe is the right one.**
Static and rule-based detectors are fundamentally brittle against novel payloads. By
training only on benign examples and treating outliers as suspicious, DynaHug sidesteps
the blacklist exhaustion problem. This is the same shift that made behaviour-based
antivirus effective against polymorphic malware, and it is long overdue in the PTM
security space. The theoretical grounding — malicious system calls like `execve` are
statistically rare in benign model loading — is clean and well-validated by the inter- vs.
intra-cluster analysis in Figure 2.

**2. Task-specific clustering is a thoughtful design choice.**
Treating a text-generation model and a feature-extraction model as drawing from the same
behavioural distribution would inflate variance and mask the signal. The empirical
justification (Figure 2's standard-deviation comparison across clusters) is convincing.
The analogy to Gorla et al.'s Android app clustering (same description → same behaviour)
is apt and grounds the idea in established program-analysis precedent.

**3. Operational scope of the evaluation is credible.**
25,000+ PTMs across real HF models, real MalHug samples, and two categories of
synthetic injection (MalHug-style and PyPI-based reverse shells) is a serious dataset. The
choice to inject payloads using `Fickling` into benign host models — and to set up a
`netcat` oracle to confirm reverse-shell execution — demonstrates real engineering rigour
rather than toy evaluation.

**4. SHAP explainability is underrated.**
Figure 5's revelation that `set_robust_list`, `clone`, and `futex` frequency are the most
discriminative features for malicious detection is genuinely useful. This is a step toward
understanding *why* the model flags something, not just *that* it flags it.

### Weaknesses

**1. The "popularity implies benign" assumption is both load-bearing and untested.**
The entire training set is built from the top-K liked models on Hugging Face, on the
reasoning that popular models are unlikely to be malicious. This is intuitive but
unverified. Engagement metrics can be gamed. More critically, if a sophisticated attacker
knew DynaHug profiled popular models, they could inflate engagement on a poisoned model
to contaminate the training distribution — a data-poisoning threat the paper does not
address. The assumption should at minimum be stress-tested.

**2. Evaluation heavily relies on synthetic malicious samples.**
Table 5 reveals that in the text-classification cluster, only four (4) real malicious models
exist in the test set. The vast majority of the evaluation signal comes from synthetically
injected payloads. While the injection methodology is careful, it necessarily captures a
limited distribution of how adversaries actually construct malicious pickles. A report of
F1 = 0.9893 on the text-classification cluster should be read cautiously given this
imbalance.

**3. Adaptive adversaries are not evaluated.**
Section 9.6 tests four "advanced" evasion techniques (anti-VM, staged, obfuscated,
delayed), but these are generic stealthy-malware heuristics, not attacks designed
specifically to evade DynaHug. A mimicry attacker — one with white-box knowledge of
DynaHug's feature set — could deliberately pad their payload's execution with benign-
frequency `brk`, `futex`, and `read` calls to push the syscall distribution back inside
the learned benign manifold. This class of mimicry attack has defeated syscall-based
anomaly detectors historically (Wagner & Soto, 2002) and DynaHug provides no defence
against it.

**4. Operational scalability is unaddressed.**
Dynamic analysis per model is expensive: spin up Docker, deserialize, trace, parse. The
paper never provides per-model latency or cost figures. Hugging Face receives hundreds
of new model uploads per day across 1M+ existing artifacts. Without a throughput
analysis, it is impossible to judge whether DynaHug is deployable at hub scale or only
usable as a secondary, on-demand scanner.

**5. Critical gap: detection without explanation.**
DynaHug tells you *that* a model is malicious but not *why*. The SHAP feature importance
is a global post-hoc explanation, not a per-prediction diagnostic. A security engineer
receiving a malicious flag still must manually investigate to determine what the payload
does, what data it exfiltrates, and whether the model can be repaired. This is the
most important missing capability from a practical forensics standpoint.

### Lessons for the Theme

DynaHug establishes a strong behavioural baseline but leaves the *debugging* and *repair*
problem entirely open. Knowing a syscall distribution is anomalous is a detection result,
not an explanation. The natural next question is: can we learn *which specific syscalls,
in which sequence, under which model conditions* constitute a malicious circumstance?
This is precisely what Alhazen-style circumstance learning could contribute.

---

## Review 2: When Does My Program Do This? Learning Circumstances of Software Behavior (Alhazen)

### Context

Alhazen (Kampmann et al., 2023) addresses a classical debugging question: not just *does*
a program exhibit behaviour B (e.g., a crash), but *under what input conditions* does it
do so? Given a program, a behaviour of interest (typically a failing vs. passing oracle),
and a set of input examples, Alhazen applies a decision-tree classifier over
*grammar-derived input features* to produce human-readable predicates — "circumstances"
— that characterise when the behaviour occurs. For example, rather than knowing a URL
parser crashes, you learn that it crashes *when the port number exceeds 65535 AND the
scheme is ftp*. The paper demonstrates the technique on real-world programs from the
fuzzing literature (e.g., Rhino, MathJax) and shows that the learned predicates are both
accurate (high precision/recall) and interpretable.

### Strengths

**1. The problem framing is both correct and underserved.**
Reproducing a bug is the first step in debugging, but understanding the input space that
triggers it is what enables a fix. Alhazen formalises this as a supervised learning problem
over a structured input grammar, which is the right abstraction: it is the grammar — not
raw byte sequences — that carries semantic meaning about input structure.

**2. Decision trees are well-chosen for this domain.**
Interpretability is non-negotiable in debugging contexts. A random forest might have
better discriminative accuracy, but the output is a black box. A decision tree produces a
conjunctive rule ("height ≥ 2 AND port > 65535") that a developer can directly reason
about, test by construction, and translate into a fix or a guard. The choice is deliberate
and principled.

**3. Grammar-driven features enable semantic generalisation.**
Unlike raw token or byte-level features, grammar-derived features (e.g., *is the URL
port field present? is the scheme HTTP?*) generalise across surface-level syntactic
variation. Two inputs that look textually different can map to the same feature vector if
they share structural semantics. This is exactly the right granularity for characterising
*conditions*, not *examples*.

**4. The active learning loop is practical.**
Alhazen does not just train on a fixed set — it iteratively generates new candidate inputs,
executes them, labels them, and refines the tree. This is well-suited to security settings
where initial malicious examples are scarce (a direct echo of DynaHug's class-imbalance
problem).

### Weaknesses

**1. Assumes a well-specified input grammar.**
The technique's entire feature representation depends on having a formal grammar for the
input language. For domains like Python pickle bytecode or Hugging Face model files,
grammars are either non-existent, partially specified, or proprietary. Writing a complete,
correct pickle grammar capable of covering the full opcode space — including novel PyPI-
based payloads — would be a substantial research contribution in itself, not a
prerequisite one can assume.

**2. Circumstance predicates are necessary but not sufficient for debugging.**
Alhazen tells you *when* a program crashes; it does not tell you *where* or *why* in the
code. Mapping a learned predicate (e.g., "this model triggers a socket call above
frequency threshold X") back to a specific pickle opcode, instruction offset, or payload
fragment requires additional dynamic analysis or static analysis. The paper does not
address this traceability gap.

**3. Scalability to complex, multi-modal feature spaces is unclear.**
Standard program inputs (URLs, JSON, arithmetic expressions) have well-bounded feature
spaces derivable from small grammars. PTM syscall traces involve hundreds of distinct
system calls across thousands of trace entries per model. The combinatorial space of
feature conjunctions is enormous. Whether Alhazen's tree induction remains tractable and
informative at this scale is an open question the paper does not address.

**4. The technique is sound only when the oracle is reliable.**
The pass/fail label is the ground truth for tree training. In the malicious PTM domain,
this oracle is noisy: existing detectors (PickleScan, etc.) miss many malicious models
and flag false positives. If Alhazen were applied using current scanner output as the
oracle, the learned circumstances would inherit these errors.

### Applicability to the Theme

Alhazen's core contribution — replacing point-level detection with *condition learning* —
maps naturally onto malicious PTM debugging. Instead of asking "is this model malicious?",
Alhazen would ask: "under what conditions (what model structure, what syscall frequency
profile, what task cluster) does a model exhibit malicious behaviour?" The output would
be human-readable rules usable not just for detection but for forensic explanation and
policy generation. The key transfer challenge is constructing a sufficiently expressive
feature representation for the pickle/PTM domain — the equivalent of a grammar for model
serialisation formats. If this could be achieved, the learned circumstances could directly
guide repair (which opcode sequences to remove or replace) and monitoring (which
runtime signatures to watch for).

---

## Review 3: Semantic Debugging (AVICENNA)

### Context

AVICENNA (Straubinger et al., 2024) extends the Alhazen paradigm by replacing the
decision tree with *semantic input constraints* expressed in a formal specification
language (ISLa). Where Alhazen produces conjunctions of feature predicates over a
grammar, AVICENNA produces universally-quantified constraints over the grammar's parse
tree — for instance, "for all nodes of type `port`, the numeric value is greater than
65535". These are stronger, more general statements than Alhazen's flat predicates, and
they can express *relational* properties between parts of an input (e.g., "the scheme
field is `ftp` *and* the port field is absent") that a flat decision tree cannot. Like
Alhazen, AVICENNA uses an active learning loop: it generates candidate inputs that
satisfy a hypothesised constraint, executes them, and refines the constraint to match
observed pass/fail outcomes. The technique is evaluated on the same benchmarks as
Alhazen and achieves substantially better precision and recall.

### Strengths

**1. Semantic constraints are strictly more expressive than feature conjunctions.**
Alhazen's decision tree can express "port > 65535 AND scheme = ftp" as a flat
conjunction, but it cannot express "every URL in a batch has a port > 65535" or
"if scheme = ftp then host must be absent". ISLa constraints can. For complex malicious
payloads that exploit structural relationships between pickle opcodes (e.g., a
`REDUCE` following a specific `GLOBAL` import), this expressiveness is precisely what is
needed.

**2. The formal constraint output is directly actionable.**
An ISLa constraint is a machine-readable specification, not just a human-readable
summary. It can be fed into a constraint solver to *generate* new inputs satisfying the
circumstance, fed into a program verifier to check whether a proposed fix eliminates the
condition, or used as a monitoring rule in a runtime scanner. This closes the gap between
*explaining* malicious behaviour and *acting on* the explanation.

**3. Active generation is a significant advantage over passive collection.**
Rather than waiting for diverse malicious examples to be discovered in the wild, AVICENNA
generates targeted inputs that probe the boundary of the learned constraint. Applied to
PTM debugging, this would correspond to *synthesising* new malicious model variants to
probe whether a proposed fix (e.g., removing a specific opcode) genuinely eliminates the
malicious circumstance.

**4. Precision-first evaluation is appropriate for security.**
The paper evaluates constraints by precision (how rarely the learned constraint
characterises benign inputs as malicious) as well as recall (how often it captures
genuinely malicious inputs). In a security context, false positives erode user trust faster
than false negatives — this evaluation priority is correct.

### Weaknesses

**1. Requires ISLa grammar specification — an even higher bar than Alhazen.**
Alhazen needs a context-free grammar; AVICENNA needs an ISLa-annotated grammar with
semantic predicates pre-defined. Writing this for Python pickle opcodes is a
non-trivial research task: the pickle protocol is not a context-free language in the
traditional sense (it is a stack machine bytecode), and formalising its semantics in ISLa
would require careful analysis of the Python `pickle.py` implementation.

**2. Constraint learning may not converge on small malicious samples.**
AVICENNA's constraint refinement loop is designed for inputs that are syntactically
structured and semantically well-characterised. PTM payloads are sparse: there are
perhaps 50-100 real malicious models across all published datasets. Whether the active
learning loop generates enough diverse variants from this seed to produce tight, accurate
constraints — rather than overfitting to the observed examples — is not guaranteed.

**3. The technique does not address model-level semantics.**
Both Alhazen and AVICENNA treat inputs as syntactic objects defined by a grammar.
A PTM, however, has two layers: the serialisation format (pickle bytecode) and the
*model* itself (weights, architecture). Malicious behaviour can arise from interactions
between these layers — e.g., a payload that only activates when a specific tensor shape
is present. Neither technique has a natural way to express constraints that span these
layers.

**4. Computational cost of ISLa constraint solving is non-trivial.**
ISLa uses Z3 internally for constraint satisfaction. For complex constraints over large
grammars, solving can be expensive. Integrating this into a real-time scanning pipeline
at hub scale (HF scans every upload) would require significant optimisation.

### Applicability to the Theme

AVICENNA's key contribution to the theme is its output format: a formal, machine-readable
constraint that characterises *when* a malicious behaviour occurs. Applied to PTM
debugging, this could produce outputs like: "models are flagged as malicious when they
contain a `GLOBAL` opcode invoking a non-standard namespace AND the subsequent
`REDUCE` call frequency exceeds the benign 95th percentile". Such a constraint is
simultaneously an explanation (for the security engineer), a detection rule (for the
scanner), a repair target (remove or sandbox the specific opcode sequence), and a
monitoring predicate (for runtime). The biggest open challenge is bootstrapping the
semantic grammar of the pickle format — but this is a well-scoped engineering problem
that, once solved, would unlock the full expressiveness of AVICENNA for the PTM domain.

---

## Cross-Paper Synthesis

The three papers occupy complementary positions on a detection-to-debugging spectrum:

| Paper | What it produces | Actionability |
|---|---|---|
| DynaHug | Binary verdict (benign/malicious) | Detection only |
| Alhazen | Decision-tree rules over input features | Explanation + partial monitoring |
| AVICENNA | Formal semantic constraints (ISLa) | Explanation + monitoring + repair targeting |

DynaHug is the strongest detector but the weakest explainer. Alhazen provides human-
readable conditions but limited formal rigour. AVICENNA provides formal rigour but assumes
grammar infrastructure that does not yet exist for PTMs. A natural research arc would be
to build the pickle grammar infrastructure that enables Alhazen- or AVICENNA-style
circumstance learning *on top of* DynaHug's dynamic analysis pipeline — turning a binary
alarm into a structured, actionable debugging report.
