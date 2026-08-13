from io import BytesIO
from pathlib import Path

from recover_tool.formats.jpeg.parse import parse_jpeg
from recover_tool.formats.jpeg.priors import (
    build_jpeg_prior_pack,
    build_jpeg_prior_index,
    load_jpeg_prior_pack,
    matching_jpeg_priors,
    matching_progressive_content_priors,
)
from tests.builders.jpeg import baseline_jpeg


def test_prior_index_matches_complete_jpeg_with_same_source_fingerprints(tmp_path: Path) -> None:
    complete = baseline_jpeg(size=(16, 16))
    library = tmp_path / "library"
    library.mkdir()
    (library / "complete.jpg").write_bytes(complete)

    priors = build_jpeg_prior_index((library,))

    assert len(priors) == 1
    assert matching_jpeg_priors(complete, parse_jpeg(complete), priors) == priors


def test_progressive_content_prior_requires_unique_delete_only_match(tmp_path: Path) -> None:
    from PIL import Image

    payload = BytesIO()
    Image.new("RGB", (32, 24), (17, 83, 149)).save(payload, format="JPEG", progressive=True)
    complete = payload.getvalue()
    structure = parse_jpeg(complete)
    sof = next(segment for segment in structure.segments if segment.marker == 0xC2)
    damaged = complete[: sof.offset] + complete[sof.end_offset :]
    library = tmp_path / "library"
    library.mkdir()
    (library / "same-source.jpg").write_bytes(complete)
    (library / "different.jpg").write_bytes(baseline_jpeg(size=(32, 24)))

    priors = build_jpeg_prior_index((library,))

    assert matching_progressive_content_priors(damaged, parse_jpeg(damaged), priors) == (
        next(prior for prior in priors if prior.data == complete),
    )


def test_prior_pack_is_content_free_and_deduplicates_headers(tmp_path: Path) -> None:
    library = tmp_path / "library"
    library.mkdir()
    complete = baseline_jpeg(size=(16, 16))
    (library / "one.jpg").write_bytes(complete)
    (library / "two.jpeg").write_bytes(complete)
    pack_path = tmp_path / "training-priors.json"

    pack = build_jpeg_prior_pack(
        (library,), pack_path, origin="training_reference", license_name="internal-training", source_name="training-reference"
    )
    raw = pack_path.read_text(encoding="utf-8")

    assert len(pack.priors) == 1
    assert pack.priors[0].occurrences == 2
    assert pack.priors[0].data is None
    assert '"data"' not in raw and "one.jpg" not in raw and "two.jpeg" not in raw
    loaded = load_jpeg_prior_pack(pack_path)
    assert loaded[0].record_id == pack.priors[0].record_id
    assert loaded[0].pack_id == pack.pack_id
    assert matching_jpeg_priors(complete, parse_jpeg(complete), loaded) == loaded
