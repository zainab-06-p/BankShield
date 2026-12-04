# Stage 6 model artifacts

The `v1.2`–`v1.6` joblib files and `model_metadata.json` in this directory are
**legacy artifacts**:

* they were trained against the old **52-feature** contract;
* the current Stage 5 schema is **v2.0 (59 features, including availability
  masks)**;
* their reported `metrics.accuracy` (0.9362) comes from a **synthetic
  benchmark**, not real APKs.

`pipeline.stage6_ml.predictor.load_ensemble()` deliberately rejects these
artifacts (schema hash/version, dataset kind, deployment eligibility, feature
width). As a result, live analyses currently use the explicit
`method: "rule_based"` fallback and expose its `fallback_reason` in the report
and UI. Do **not** quote the metadata accuracy figure as production accuracy.

To install a usable model, follow `docs/ml_accuracy_audit.md`:

```powershell
# Candidate only; never writes into this directory.
py training/train_stage6_models.py --data training/data/golden.jsonl --zero-day-after YYYY-MM-DD

# After independent review, a release process may copy the reviewed
# candidate artifacts here with schema v2 metadata, dataset_kind
# "analyst_golden_set", deployment_eligible true, a decision_policy and a
# sigmoid calibration contract.
```

The legacy files remain in place only for traceability and for the regression
test that verifies they are rejected.
