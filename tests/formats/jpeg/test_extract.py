from __future__ import annotations

from recover_tool.formats.jpeg.extract import extract_jpeg_artifacts
from tests.builders.jpeg import baseline_jpeg


def test_extracts_each_complete_decodable_jpeg_island_in_source_order() -> None:
    first = baseline_jpeg(size=(2, 3), color=(10, 20, 30))
    second = baseline_jpeg(size=(4, 5), color=(40, 50, 60))
    source = b"prefix" + first + b"middle" + second + b"suffix"

    artifacts = extract_jpeg_artifacts(source)

    assert [image.data for image in artifacts.images] == [first, second]
    assert [image.source_ranges for image in artifacts.images] == [
        ((len(b"prefix"), len(b"prefix") + len(first)),),
        ((len(b"prefix") + len(first) + len(b"middle"), len(b"prefix") + len(first) + len(b"middle") + len(second)),),
    ]


def test_excludes_unterminated_or_malformed_jpeg_islands() -> None:
    complete = baseline_jpeg(size=(2, 2))
    source = b"prefix" + complete + b"middle\xff\xd8broken\xff\xd9suffix\xff\xd8truncated"

    artifacts = extract_jpeg_artifacts(source)

    assert [image.data for image in artifacts.images] == [complete]
