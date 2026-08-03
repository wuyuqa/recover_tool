# Task 3 Report: EML Virtual Header Diagnosis and Artifact Extraction

## Scope

- Added at most one bounded virtual top-level header interpretation after a premature separator.
- Added source-range-only extraction of decoded text and independently validated JPEG leaf payloads.
- Reused strict transfer decoding against the parser-retained bytes, without reserializing an EML container or re-encoding an image.
- Made EML readability require both decoded content and no parser structure issues.

## RED

The prescribed command could not start because `conda` is not available on `PATH` in this shell. The first runnable focused execution under the available Python 3.11 interpreter failed on the JPEG-extraction assertion: the initial fixture used an overlong base64 physical line, which strict MIME validation correctly rejected. The fixture was corrected to 76-byte base64 lines before implementation verification.

## GREEN

```powershell
$env:PYTHONPATH='src;.'; & 'C:\Users\86159\AppData\Local\Programs\Python\Python311\python.exe' -m pytest tests/formats/eml -q
```

```text
60 passed in 1.76s
```

## Constraints Check

- Header diagnosis reads source bytes only and returns no more than two interpretations.
- The alternate view requires a second separator, two to 32 valid fields, a MIME-structural field, and rejects boundary-like pseudo-fields.
- Extraction visits leaf parts in parser source order, skips invalid or uncertain transfer payloads, bounds text to 4 MiB and images to 16, and records original body ranges.
- JPEGs retain their original decoded bytes after marker and Pillow verification; extraction never writes, repairs, or re-encodes them.
- No evaluation, reference, sample metadata, or network behavior is imported.

## Environment Note

`conda run -n py310` remains unavailable in this shell. The focused EML suite was verified using the installed Python 3.11 interpreter above.

## Review Fixes

- Unknown declared text charsets now fall back deterministically to UTF-8 replacement after strict transfer decoding and record `unknown_charset_utf8_fallback`.
- The virtual-header structural comparison now includes `Received`, matching the parser admission rule.
- Added regression coverage for both findings and for the existing 4 MiB text and 16-image extraction bounds.

```powershell
$env:PYTHONPATH='src;.'; & 'C:\Users\86159\AppData\Local\Programs\Python\Python311\python.exe' -m pytest tests/formats/eml/test_parse_detect.py tests/formats/eml/test_extract.py -q
```

```text
30 passed in 1.93s
```
