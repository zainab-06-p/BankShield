# BankShield ML accuracy and false-positive audit

This document describes the code audit and implemented safeguards. No real
analyst-labelled Golden Set was supplied. There is **no measured improvement
in real-world accuracy, false-positive rate or malicious recall** from this work.
Synthetic results cannot establish any of those outcomes.

## Architecture and exact findings

Before this change, Stage 5 combined 52 static, Twin and dynamic features.
Stage 6 trained RF and XGBoost, generated five random stratified OOF folds,
then fitted logistic regression on their probabilities. The outer split was
random stratified 80/20. Inference used argmax, with a weighted-rule fallback.
SHAP explained the RF base model, not the fused stack. The worker could
downgrade HIGH/CRITICAL to MEDIUM based solely on zero VirusTotal detections.

| Severity | Finding in the original implementation | Why it matters | Change |
|---|---|---|---|
| CRITICAL | `ground_truth_risk(v)` computed labels from model inputs, with noise and adjacent-label flips | Circular synthetic label leakage; models learn the author's scoring formula. Noise does not establish an honest Bayes ceiling or realistic accuracy. | Removed weighted-label generator. Synthetic scenarios have explicit fixture labels and are blocked from deployment. |
| CRITICAL | Realistic-looking accuracy claims and quality gates came from synthetic random holdouts | Repeated generator tuning can improve agreement with invented labels without detecting unseen APKs. | Removed those claims from current README; archive documents are marked historical. Candidate reports carry dataset kind and metric scope. |
| CRITICAL | Random train/test and OOF folds lacked APK identity groups | Variants, developers and campaigns could appear on both sides. | Connected components across all six identity axes, group-only OOF, temporal test partition. |
| HIGH | Generator used `cert_not_psb=1` for generic and vendor apps; extractor gated it on Twin matching | Train/serve semantic drift teaches registry membership as danger. | Legacy name retained, but now means only an observed reference certificate mismatch. |
| HIGH | Generator set `twin_matched=1` for genuine PSBs while extractor used tamper risk and genuine flags | The same feature meant reference identity in training and suspiciousness in inference. | Consistent meaning: a reference comparison was performed for a candidate, regardless of verdict. |
| HIGH | Generic malware and no-reference clones received `twin_c2_servers`; spyware could receive deltas without matching | Impossible training combinations let a Twin feature act as a generic malware shortcut. | Synthetic vectors now use the production extractor and per-level masks. |
| HIGH | L3 produced injected-class lists before checking reference availability; L5 did the same for endpoints and C2 flags | Downstream lists and C2 bonus could remain nonzero despite NO_REFERENCE scores. | Comparators clear unobserved deltas; scorer and extractor gate on completed comparisons. |
| HIGH | L2 lacked missing-reference status; starter registry permissions/endpoints were treated as measured baselines | Ordinary permissions/hosts could be labelled injected against illustrative reference lists. | Explicit L2 status; engine requires a reference APK SHA-256 for those registry baselines. Measured certificate comparisons remain separately available. |
| HIGH | Public IPs, suspicious TLDs and words like `login` were called confirmed C2 | Legitimate banking endpoints naturally match these heuristics. | Expose suspicious candidates, never confirmed C2 from local host rules. |
| HIGH | No dynamic data and a clean sandbox run both became twelve zeros | Models could mistake lack of observation for benign behavior; training overused a sandbox not deployed in the app. | `dynamic_available` mask; failed sandbox outputs do not populate measurements. |
| HIGH | Matching/unknown certificate fallback returned LOW before examining other evidence | Observed malicious activity could be suppressed. | Removed global genuine-app fast path. Certificate identity is not a universal safety decision. |
| HIGH | Zero VirusTotal detections unconditionally downgraded HIGH/CRITICAL | Particularly unsafe for a zero-day evaluation; verdict and probability could disagree. | Removed downgrade; reputation remains supporting evidence. |
| HIGH | Only accuracy and family accuracy gated models; inference used argmax | Minority false positives and malicious misses were obscured. | Validation-only malicious threshold, explicit FPR/recall targets, comprehensive slice reporting. |
| MEDIUM | Raw stack probabilities and heuristic margins were described as confidence | Numeric confidence was not checked for calibration. | Separate sigmoid calibration set, Brier/reliability diagnostics, explicit uncalibrated fallback labels in UI/narrative/PDF. |
| MEDIUM | SHAP described the RF surrogate as the stack explanation | Attributions did not explain the fusion or threshold. | Clearly label RF diagnostic scope and align explained class with the actual decision policy. |
| MEDIUM | Training checked width, not full schema semantics | An ordered 52-column array could silently carry different meanings. | Canonical names, order, dtype, ranges, caps, masks, version and schema hash checked across stages. |
| LOW | Permission matching used substring containment; UI resource matches could exceed 100% | Unrelated permission suffixes or duplicated resources could distort features. | Exact terminal permission names and bounded resource similarity. |

## Implemented feature contract

`pipeline/stage5_features/schema.py` is authoritative. Schema **2.0 has 59
float32 columns**. The first 52 retain names/order for readability, but some
meanings are deliberately corrected; old artifacts are incompatible even if
someone pads their vectors. Seven new columns are appended:

| Feature | Meaning |
|---|---|
| `twin_available` | At least one genuine comparison completed |
| `twin_cert_available` | Certificate comparison returned MATCH or MISMATCH |
| `twin_manifest_available` | Reference manifest comparison completed |
| `twin_code_available` | Reference and suspicious code inventories compared |
| `twin_ui_available` | Reference and suspicious resource corpora compared |
| `twin_network_available` | Endpoint comparison completed |
| `dynamic_available` | Successful sandbox measurements supplied |

Every unavailable comparison measurement is zero **with its mask zero**.
With a reference, an observed zero has its mask one. Genuine and unrelated
comparisons differ from unknown; measured mismatch/deltas distinguish tampering
evidence. Candidate package matching alone never proves a reference exists.
`cert_not_psb` is reference-dependent despite its historical name.
`twin_c2_servers` is a legacy name for heuristic suspicious added endpoints,
not proven C2. UI similarity likewise does not prove malicious impersonation.
There was no separate code-similarity feature; injected class counts are gated.

All normalization caps and SDK offsets are declared in the schema. Binary
features must be 0/1; non-finite values, out-of-range vectors, inconsistent masks
and feature-order/hash mismatches are rejected. Static missing values retain
historical defaults, including SDK 21/33: **this is a remaining limitation**.
Production Golden Set ingestion requires static manifest data; a future schema
should distinguish per-static-stage failure from negative findings as well.
Upload and worker cache checks invalidate results produced with an older schema.

## Recommended architecture

Keep the RF/XGB/OOF-logistic stack as the initial baseline, using universal
features plus explicitly optional Twin evidence. The repository has no real
labelled evidence that justifies replacing it with three trained models now.
The mask contract fixes an immediate semantic problem without inventing that
evidence. Absence masks can themselves become shortcuts: review their importance
and evaluate real no-reference cases before deployment.

On the Golden Set, compare a universal-only model, the masked full model, and a
separate clone/tampering model fused with universal risk. Train the clone head
only on valid reference comparisons, and fit any fusion on group-isolated OOF
predictions. Favor separate heads if measured clone coverage and no-reference
performance support them. Matching certificates may reduce clone suspicion,
but must never veto independent malware evidence.

## Dataset and labelling contract

Training accepts JSONL records of **real APK stage outputs**, re-extracted by
the same Stage 5 implementation used by inference. Legacy NPZ files lacking
provenance/schema/group metadata are rejected rather than silently converted.
Each record requires:

- `sample_id`: actual APK SHA-256; duplicate hashes rejected.
- `label`: LOW, MEDIUM, HIGH or CRITICAL; `label_source: "analyst"`, reviewer
  identity in `analyst`, and a nonempty `evidence` review reference.
- `first_seen`: independently recorded ISO date, never download time substituted
  after choosing a temporal boundary.
- `scenario_family`, `app_category`, and Boolean `is_banking`, `is_malicious`.
- `package_lineage`, `developer`, `apk_family`: reviewed identities. Also supply
  `malware_family`, `clone_family`, `campaign`; use empty strings only where
  inapplicable. Malicious records require a reviewed malware family.
- `static`, optional `twin`, optional `dynamic`: original stage result objects.
- `schema_hash` and `feature_names`: exactly those exported by `schema.py` at
  extraction time. Changing the schema requires re-extraction.

These fields are attestations, not automatic proof of label quality. Verify APK
hashes, provenance, reference version, signing-key rotation and authorized vendor
signatures against acquisition records. Never derive analyst labels from the
model score, this heuristic, or zero VirusTotal detections alone. Use two-reviewer
adjudication for disagreements and quarantine uncertain/PUA cases from the
malicious-versus-legitimate benchmark until the label policy is resolved.

For this policy, HIGH/CRITICAL mean independently confirmed malicious; LOW means
legitimate and MEDIUM means non-malicious privacy/security concern. Legitimate
applications should not get HIGH labels just for sensitive permissions. If the
product needs a different meaning of MEDIUM, revise the binary target explicitly.

Hard negatives cover legitimate banking, UPI/fintech, vendor banking, SMS,
call-log, accessibility, device-management, security, overlay, permission-heavy,
dynamic-loading, obfuscated and network-heavy apps. Exact accepted category
names are in `training/golden_set.py`. Include multiple vendors/versions and
real deployment proportions, with and without references and sandbox coverage.
The fixtures cover these categories for regression only. Category coverage is
reported per partition; a single row is not sufficient statistical support.

## Split strategy and execution

Union samples sharing **any** package lineage, developer, malware family, clone
family, campaign or APK family. Take transitive closure: concatenated keys do
not prevent leakage across one shared identity. Resolve unknown identities
before evaluation; do not make every sample its own invented family.

Choose the temporal cutoff before reading test outcomes. Only groups first
seen on/after that date enter the unseen test set. Groups wholly before it form
the development pool. Groups spanning the date are excluded and recorded,
preventing an earlier family member from contaminating the unseen set.
Split the development groups into approximately 70% training, 15% calibration,
15% validation. Within training use five StratifiedGroupKFold OOF folds.
Insufficient class coverage fails with an actionable error; it never falls back
to a random row split. Small or connected corpora may require collecting more
independent families, rather than trying seeds until the score looks good.

```powershell
# Pipeline check only; candidate cannot be used by production inference.
py training/train_stage6_models.py --synthetic-smoke --trees 20

# Real data: replace the illustrative date with a predeclared cutoff.
py training/train_stage6_models.py --data training/data/golden.jsonl --zero-day-after 2026-06-01
```

Each run writes a new `training/runs/` directory with artifacts, schema, dataset
hash, sample split manifests, metrics and error analysis. Existing output
directories and the live model directory are refused. All runs are candidates
with `deployment_eligible: false`; **none are automatically promoted**. After
independent review on adequate real data, a release process may set this flag
on a reviewed `analyst_golden_set` candidate and install its complete artifacts.
Do not approve synthetic artifacts or simply relabel their metadata. The loader
also checks estimator input widths and class order. Existing v1.x artifacts
remain on disk for traceability but are rejected by schema v2.

## Thresholds, calibration, tuning and evaluation

The unchanged baseline tree depths and learning rate are not advertised as
optimized. XGBoost now receives class-balanced training weights; RF retains
balanced bootstrap weights. Logistic regression is fitted only on grouped OOF
base probabilities. A frozen stack meta learner receives sigmoid calibration
on separate groups; RF/XGB/raw-stack/calibrated-stack Brier scores and class
reliability bins are reported on validation. Isotonic is a future comparison
when each class has enough independent calibration samples.

Select the HIGH/CRITICAL action boundary using `P(HIGH)+P(CRITICAL)` on validation.
Maximize malicious recall subject to the declared FPR limit (default 1%), then
precision; require the declared recall target (default 90%) to mark constraints
met. These are provisional operating targets, not achieved guarantees. If they
conflict, record the failure; do not claim success by maximizing accuracy.
Within the selected side of the boundary, choose the more probable risk tier.

Freeze features, models, calibration and policy before test evaluation. Report
accuracy, macro/weighted and per-class precision/recall/F1, confusion matrix,
FPR/FNR/specificity, malicious precision/recall, macro OVR ROC-AUC, average
precision (reported as PR-AUC), and multiclass Brier/reliability bins. Undefined
metrics or empty slices are null/not-evaluated, never perfect scores. Cohorts
include legitimate banking/non-banking, fake banking, generic malware, unseen
malware families/banking apps and both Twin-availability states, plus each
scenario. Every FP and FN carries its full vector, true/predicted class,
probabilities, category, availability and RF SHAP diagnostics if available.
Missing SHAP produces an explicit reason. Recurring categories/availability
patterns are counted; attributions are associations, not causal proof.

Before release, analysts must interpret those error cases and review confidence
intervals using group bootstrap, sample support and realistic class prevalence.
Those statistical release checks and measured architecture comparisons remain
future work because no Golden Set was supplied. A candidate-check pass alone
does not qualify a model for production.

Only after this dataset audit, use nested grouped development CV for RF leaf
size/depth, XGB depth/regularization/subsampling and logistic C/class weighting.
Compare feature removal and permission interactions there, inspect redundant
`str_has_ips`/`str_ip_count`, and flag suspiciously dominant certificate,
availability or dynamic features. Never use final test SHAP/errors to select
features for the same claimed test score. Once errors inform a new version,
retire that holdout as development and acquire a new final holdout.

## Prioritized remaining work

1. **P0 implemented:** corrected feature contracts, per-level missingness,
   synthetic deployment rejection, removed unsafe certificate/VT shortcuts.
2. **P0 implemented:** real-data ingestion, group-safe OOF and temporal splits,
   separate calibration/validation, consistent saved inference threshold.
3. **P1 implemented:** hard-negative fixtures/coverage, slice metrics, FP/FN
   records, RF SHAP scope, uncalibrated fallback labels and regression checks.
4. **P1 requires real APKs:** collect/adjudicate the Golden Set and verified
   reference corpus; evaluate realistic sandbox-disabled prevalence. Do not
   declare the data-dependent performance goals complete before this step.
5. **P2 after data:** nested grouped tuning, ablations and separate-head comparison,
   confidence intervals, drift monitoring and a reviewed model release.

Method references: scikit-learn documents [group cross-validation](https://scikit-learn.org/stable/modules/cross_validation.html),
[disjoint calibration data](https://scikit-learn.org/1.6/modules/generated/sklearn.calibration.CalibratedClassifierCV.html),
and [separate threshold-tuning data](https://scikit-learn.org/1.5/modules/classification_threshold.html).

## Verification in this workspace

The unit suite passed (130 tests), including schema/missingness, temporal/group
isolation, threshold tradeoffs, legacy-model rejection, cache invalidation and
worker integration. The frontend production build passed. A 12-tree synthetic
smoke run exercised grouped OOF fitting, sigmoid calibration, validation policy
selection, reporting, artifact serialization and RF SHAP on FP/FN cases. Its
candidate metadata explicitly disables deployment. These checks do not measure
real APK detection performance. ML checks used NumPy 2.2.6, scikit-learn 1.7.2,
XGBoost 3.2.0 and SHAP 0.49.1 from a project-local ignored dependency folder.
