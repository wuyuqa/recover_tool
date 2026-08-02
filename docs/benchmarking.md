# Competition Gate Benchmark

## Environment

- CPU: AMD Ryzen 7 5800H with Radeon Graphics, 8 cores / 16 logical processors
- RAM: 17,041,780,736 bytes (15.87 GiB)
- Python: CPython 3.11.7
- Dependencies: Pillow 12.3.0, pypdf 6.14.2, pikepdf 10.11.0, pypdfium2 5.12.1
- Peak worker count: 1. The gate evaluates files sequentially and invokes `recover_one` per sample.

## Method

The evaluation CLI is `python -m recover_tool.evaluation.gate --root <training-root> --report .artifacts/training-gate.json`.
It groups each clean sample plus five deterministic mutations by original identity, stratifies JPEG/PDF/EML identities into five folds with seed `20260731`, calibrates only `ThresholdConfig` on folds 0-3, and reports fold 4 without changing the configuration.

The evaluated configuration was version 1: `confident_threshold=0.55`, `unknown_threshold=0.35`, and `margin=0.05`. Calibration maximizes development known recall, then minimizes negative false positives; deterministic tie-breakers select the stricter confidence thresholds. It does not derive runtime behavior from IDs, paths, hashes, reference answers, or any file-specific weights. Preliminary-round hidden labels were not used for tuning.

The gate reads the training corpus and writes its report plus transient recovered outputs only under `.artifacts`. The integration fixture snapshots all damaged and reference bytes before and after `run_gate` and asserts equality.

## Training-Set Evidence

Source corpus: the provided pre-competition training dataset.

- Current expected corpus counts: 60 training, 72 synthetic holdout, 6 negatives, 36 easy, 12 medium, 12 hard
- Wall time: 1,069.797 seconds
- Report SHA-256: `a74dc5df43e4dc7ad158c24cd66664822229d4e71311f9d90f24d25cc5b94068`
- Reported gate result: **failed**

| Metric | Result | Required |
| --- | ---: | ---: |
| Training known recall | 0.7000 | 1.0000 |
| Synthetic holdout known recall | 1.0000 | >= 0.9800 |
| Unknown false-positive rate | 0.0000 | <= 0.0100 |
| Easy compatibility load rate | 0.4167 | 1.0000 |
| Medium structural repair rate | 0.0000 | 1.0000 |
| Hard official-like non-regression rate | 1.0000 | 1.0000 |
| Randomized-name decision mismatches | 0 | 0 |
| Reference-isolation violations | 0 | 0 |
| Batch elapsed seconds | 1,069.797 | < 6,600 |

This report was produced before the clean-plus-five-mutations correction and therefore contains 60, rather than 72, synthetic holdout samples. It remains valid evidence of the training detection and repair failures, but it is not a compliant final gate result for the corrected method. A corrected full gate run was not started after the bounded evaluation process was terminated.

The report explicitly identifies failed training detection samples (`01, 04, 06, 08, 10, 16, 22, 23, 31, 32, 33, 37, 41, 46, 51, 52, 54, 55`), easy load samples (21 IDs), and medium structural samples (all 12 IDs). The immediate algorithmic gap is damaged-input detection and format repair, rather than the prior holdout classification, open-set rejection, randomized-name stability, runtime isolation, or batch time.

The report is generated for evaluation only. Runtime modules are AST-audited to reject imports from `recover_tool.evaluation`.
