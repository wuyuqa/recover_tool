from __future__ import annotations

from pathlib import Path

import pytest
from PIL import Image

from recover_tool.core.model import FileType
from recover_tool.evaluation.corpus import iter_training_pairs
from recover_tool.evaluation.metrics import normalized_lcs, pixel_match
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
    assert normalized_lcs("abcdef", "abxef") == 4 / 6
    assert normalized_lcs("", "anything") == 0.0
    assert normalized_lcs("abc", "abc") == 1.0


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

    assert pixel_match(reference, recovered) == 1.0
    assert pixel_match(reference, different_size) == 0.0

    Image.new("RGB", (2, 1), ((1, 2, 4))).save(recovered)
    assert pixel_match(reference, recovered) == 2 / 3
