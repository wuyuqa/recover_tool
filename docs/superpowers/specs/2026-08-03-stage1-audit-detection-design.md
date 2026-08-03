# Stage 1 Audit And Detection Design

Date: 2026-08-03
Status: ready for review

## Goal

Make the first-stage type audit match the real file content, while keeping
repair/final selection separate. Then tighten EML and JPEG detection so
body-only EML and marker-damaged JPEG are still recognized without using any
dataset labels.

## Constraints

- Runtime decisions use only bytes and parsed structure from the file.
- No filename, difficulty, sample order, or ground-truth label is used.
- Stage 1 audit must stay visible even if later repair escalation ends in
  `UNKNOWN`.
- Stage 1 changes must not add repair behavior.

## Changes

### 1. Split audit state

- Keep the pure detection result from `fuse_evidence(...)` as the stage-1
  result.
- Store the post-escalation result separately.
- Audit JSON should expose both so the report can show:
  - what the detectors thought first
  - what the repair pipeline finally published

### 2. EML detector

- Give positive weight to strong body evidence when headers are damaged but
  the parsed body is still coherent.
- Use decoder output such as decoded text length, round-trip integrity, MIME
  part structure, and quoted-printable / multipart cues.
- Keep negative evidence for NUL-heavy or invalid-header garbage.
- Do not require a full RFC header cluster for every EML.

### 3. JPEG detector

- Demote identifier-only evidence so `JFIF` or `Exif` alone cannot make a
  confident JPEG.
- Require a coherent marker chain before confident JPEG selection.
- Allow bounded credit for resynchronizable damaged JPEGs, but only when the
  parsed structure still shows real JPEG topology.
- Keep weak or broken marker streams in `UNKNOWN_CANDIDATE` instead of forcing
  them into confident JPEG.

## Acceptance

- Stage-1 audit and final audit are both visible.
- The training set still matches its expected type counts under stage-1
  reporting.
- Header-damaged EMLs and front-damaged JPEGs get the correct stage-1 type
  more often, without increasing obvious false positives.

## Out Of Scope

- PDF repair logic.
- Final publication logic.
- GPU work.
