from __future__ import annotations

from pathlib import Path

import pytest
from PIL import Image

from recover_tool.core.model import FileType
from recover_tool.evaluation.corpus import iter_training_pairs
from recover_tool.evaluation import metrics
from recover_tool.evaluation.mutations import MutationSpec, apply_mutation


def test_multiple_deletions_use_original_offsets() -> None:
    spec = MutationSpec(
        seed=7,
        deletions=((1, 3), (6, 8)),
        replacements=(),
        zero_ranges=(),
    )

    assert apply_mutation(b"abcdefghij", spec) == b"adefij"


def test_mutations_are_seeded_and_reject_overlapping_source_ranges() -> None:
    spec = MutationSpec(
        seed=7,
        deletions=(),
        replacements=((1, 4),),
        zero_ranges=((5, 7),),
    )

    assert apply_mutation(b"abcdefgh", spec) == apply_mutation(b"abcdefgh", spec)
    with pytest.raises(ValueError, match="overlap"):
        apply_mutation(
            b"abcdefgh",
            MutationSpec(0, ((1, 3),), ((2, 4),), ()),
        )


def test_mutation_ranges_must_be_sorted_non_overlapping_and_in_bounds() -> None:
    with pytest.raises(ValueError, match="sorted"):
        apply_mutation(b"abcdefgh", MutationSpec(0, ((4, 5), (1, 2)), (), ()))
    with pytest.raises(ValueError, match="bounds"):
        apply_mutation(b"abcdefgh", MutationSpec(0, (), ((1, 9),), ()))


@pytest.mark.parametrize(
    "mutation_spec",
    [
        MutationSpec(0, ((1.5, 2),), (), ()),
        MutationSpec(0, ((True, 2),), (), ()),
        MutationSpec(0, ((1, 2, 3),), (), ()),
        MutationSpec(0, ("not-a-range",), (), ()),
    ],
)
def test_mutation_ranges_reject_malformed_members_and_shapes(
    mutation_spec: MutationSpec,
) -> None:
    with pytest.raises(ValueError, match="range"):
        apply_mutation(b"abcdefgh", mutation_spec)


def test_combined_mutations_use_original_source_coordinates() -> None:
    spec = MutationSpec(
        seed=7,
        deletions=((1, 3),),
        replacements=((4, 6),),
        zero_ranges=((7, 9),),
    )

    assert apply_mutation(b"abcdefghij", spec) == b"ad\xa5Mg\x00\x00j"


def test_normalized_lcs_tolerates_reordered_or_missing_text_only_by_lcs() -> None:
    assert metrics.normalized_lcs("abcdef", "abxef") == 4 / 6
    assert metrics.normalized_lcs("", "anything") == 0.0
    assert metrics.normalized_lcs("abc", "abc") == 1.0


def test_lcs_f1_penalizes_extra_page_furniture_without_changing_recall() -> None:
    reference = "body"
    recovered = "HEADER body FOOTER"

    assert metrics.normalized_lcs(reference, recovered) == 1.0
    assert metrics.normalized_lcs_f1(reference, recovered) == pytest.approx(8 / 22)


def test_iter_training_pairs_matches_id_difficulty_and_reference_type(tmp_path: Path) -> None:
    damaged = tmp_path / "damaged"
    reference = tmp_path / "reference"
    (damaged / "01_12").parent.mkdir(parents=True)
    (damaged / "01_12").write_bytes(b"broken")
    (reference / "01").mkdir(parents=True)
    reference_path = reference / "01" / "original.jpg"
    reference_path.write_bytes(b"clean")

    pairs = list(iter_training_pairs(tmp_path))

    pair = pairs[0]
    assert (pair.file_id, pair.difficulty, pair.file_type) == ("01", "12", FileType.JPEG)
    assert pair.damaged_path == damaged / "01_12"
    assert pair.reference_path == reference_path


def test_iter_training_pairs_ignores_materials_subtree(tmp_path: Path) -> None:
    (tmp_path / "damaged").mkdir()
    (tmp_path / "damaged" / "01_easy").write_bytes(b"broken")
    (tmp_path / "reference" / "01" / "materials").mkdir(parents=True)
    main = tmp_path / "reference" / "01" / "original.jpg"
    main.write_bytes(b"clean")
    (tmp_path / "reference" / "01" / "materials" / "attachment.jpg").write_bytes(b"extra")

    pair = next(iter_training_pairs(tmp_path))
    assert pair.reference_path == main
    assert pair.reference_text_paths == ()
    assert pair.reference_image_paths == ()


def test_iter_training_pairs_exposes_only_matching_reference_materials(tmp_path: Path) -> None:
    (tmp_path / "damaged").mkdir()
    (tmp_path / "damaged" / "01_easy").write_bytes(b"broken")
    materials = tmp_path / "reference" / "01" / "materials"
    (materials / "texts").mkdir(parents=True)
    (materials / "images").mkdir()
    main = tmp_path / "reference" / "01" / "mail.eml"
    main.write_bytes(b"clean")
    text = materials / "texts" / "mail-1.txt"
    image = materials / "images" / "mail-2.jpg"
    text.write_text("body", encoding="utf-8")
    image.write_bytes(b"image")
    (materials / "texts" / "other-1.txt").write_text("other", encoding="utf-8")
    (materials / "images" / "mail.png").write_bytes(b"wrong extension")

    pair = next(iter_training_pairs(tmp_path))

    assert pair.reference_text_paths == (text,)
    assert pair.reference_image_paths == (image,)


@pytest.mark.parametrize("reference_name", ["unexpected.txt", "original.JPG"])
def test_iter_training_pairs_rejects_unexpected_reference_extensions(
    tmp_path: Path, reference_name: str
) -> None:
    (tmp_path / "damaged").mkdir()
    (tmp_path / "damaged" / "01_easy").write_bytes(b"broken")
    (tmp_path / "reference" / "01").mkdir(parents=True)
    (tmp_path / "reference" / "01" / reference_name).write_bytes(b"clean")

    with pytest.raises(ValueError, match="extension"):
        list(iter_training_pairs(tmp_path))


def test_iter_training_pairs_rejects_missing_or_duplicate_references(tmp_path: Path) -> None:
    (tmp_path / "damaged").mkdir()
    (tmp_path / "damaged" / "01_easy").write_bytes(b"broken")

    with pytest.raises(ValueError, match="missing"):
        list(iter_training_pairs(tmp_path))

    (tmp_path / "reference" / "01").mkdir(parents=True)
    (tmp_path / "reference" / "01" / "one.jpg").write_bytes(b"clean")
    (tmp_path / "reference" / "01" / "two.pdf").write_bytes(b"clean")
    with pytest.raises(ValueError, match="exactly one"):
        list(iter_training_pairs(tmp_path))


def test_pixel_match_uses_exact_rgb_channels_without_resizing(tmp_path: Path) -> None:
    reference = tmp_path / "reference.png"
    recovered = tmp_path / "recovered.png"
    different_size = tmp_path / "different-size.png"
    Image.new("RGB", (2, 1), ((1, 2, 3))).save(reference)
    Image.new("RGB", (2, 1), ((1, 2, 3))).save(recovered)
    Image.new("RGB", (1, 1), ((1, 2, 3))).save(different_size)

    assert metrics.pixel_match(reference, recovered) == 1.0
    assert metrics.pixel_match(reference, different_size) == 0.0

    Image.new("RGB", (2, 1), ((1, 2, 4))).save(recovered)
    assert metrics.pixel_match(reference, recovered) == 2 / 3


def test_normalized_text_payload_normalizes_line_endings_unicode_and_whitespace() -> None:
    assert metrics.normalized_text_payload("cafe\u0301\r\n\t  next\rline") == "caf\u00e9 next line"
    assert metrics.normalized_text_payload("  cafe\u0301\t") == " caf\u00e9 "


def test_weighted_content_score_uses_reference_payload_weight(tmp_path: Path) -> None:
    reference_image = tmp_path / "reference-1.jpg"
    candidate_image = tmp_path / "candidate-1.jpg"
    Image.new("RGB", (2, 1), (10, 20, 30)).save(reference_image)
    Image.new("RGB", (2, 1), (10, 20, 30)).save(candidate_image)

    combined, text, image, weight = metrics.weighted_content_score(
        "abcd", "ab", (reference_image,), (candidate_image,)
    )

    assert text == pytest.approx(0.5)
    assert image == pytest.approx(1.0)
    assert 0.0 < weight < 1.0
    assert combined == pytest.approx(weight * text + (1.0 - weight) * image)


def test_weighted_content_score_uses_best_distinct_image_pairs(tmp_path: Path) -> None:
    references = (tmp_path / "reference-1.jpg", tmp_path / "reference-2.jpg")
    candidates = (tmp_path / "candidate-1.jpg", tmp_path / "candidate-2.jpg")
    Image.new("RGB", (1, 1), (10, 20, 30)).save(references[0])
    Image.new("RGB", (1, 1), (40, 50, 60)).save(references[1])
    Image.new("RGB", (1, 1), (40, 50, 60)).save(candidates[0])
    Image.new("RGB", (1, 1), (10, 20, 30)).save(candidates[1])

    _, text, image, weight = metrics.weighted_content_score("", "", references, candidates)

    assert text == 0.0
    assert image == pytest.approx(1.0)
    assert weight == 0.0


def test_reference_text_weight_uses_exact_multi_file_payload_bytes(tmp_path: Path) -> None:
    from recover_tool.evaluation.gate import _artifact_text, _artifact_text_bytes

    text_paths = (tmp_path / "reference-1.txt", tmp_path / "reference-2.txt")
    text_paths[0].write_bytes(b"a")
    text_paths[1].write_bytes(b"b")
    image = tmp_path / "reference-1.jpg"
    Image.new("RGB", (1, 1), (10, 20, 30)).save(image)

    reference_text = _artifact_text(text_paths)
    reference_bytes = _artifact_text_bytes(text_paths)
    _, _, _, weight = metrics.weighted_content_score(
        reference_text,
        "",
        (image,),
        (),
        reference_text_bytes=reference_bytes,
    )

    assert reference_text == "ab"
    assert reference_bytes == 2
    assert weight == pytest.approx(2 / (2 + image.stat().st_size))


def test_image_matching_uses_lexical_artifact_path_tie_break(tmp_path: Path) -> None:
    references = (tmp_path / "reference-2.jpg", tmp_path / "reference-1.jpg")
    candidates = (tmp_path / "candidate-2.jpg", tmp_path / "candidate-10.jpg")
    for path in (*references, *candidates):
        Image.new("RGB", (1, 1), (10, 20, 30)).save(path)

    score, pairs = metrics._maximum_weight_image_matching(references, candidates)

    assert score == pytest.approx(2.0)
    assert [(reference.name, candidate.name if candidate else None) for reference, candidate in pairs] == [
        ("reference-1.jpg", "candidate-10.jpg"),
        ("reference-2.jpg", "candidate-2.jpg"),
    ]
