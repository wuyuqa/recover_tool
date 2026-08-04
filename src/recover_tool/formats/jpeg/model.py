from __future__ import annotations

from dataclasses import dataclass

from recover_tool.core.model import DamageIssue


@dataclass(frozen=True, slots=True)
class EntropyEvent:
    kind: str
    offset: int
    marker: int


@dataclass(frozen=True, slots=True)
class JpegEntropyRegion:
    start: int
    end: int
    restart_markers: tuple[int, ...]
    terminal_marker: int | None


@dataclass(frozen=True, slots=True)
class JpegSegment:
    marker: int
    offset: int
    end_offset: int
    length: int | None
    payload: bytes


@dataclass(frozen=True, slots=True)
class JpegFrameComponent:
    component_id: int
    horizontal_sampling: int
    vertical_sampling: int
    quantization_table_id: int


@dataclass(frozen=True, slots=True)
class JpegFrame:
    marker: int
    offset: int
    precision: int
    width: int
    height: int
    components: tuple[JpegFrameComponent, ...]
    valid: bool

    @property
    def component_ids(self) -> tuple[int, ...]:
        return tuple(component.component_id for component in self.components)


@dataclass(frozen=True, slots=True)
class JpegScanComponent:
    component_id: int
    dc_table_id: int
    ac_table_id: int


@dataclass(frozen=True, slots=True)
class JpegScan:
    offset: int
    end_offset: int
    entropy_start: int
    entropy_end: int
    components: tuple[JpegScanComponent, ...]
    spectral_start: int
    spectral_end: int
    successive_high: int
    successive_low: int
    frame_marker: int | None
    frame_component_ids: tuple[int, ...]
    valid: bool

    @property
    def component_ids(self) -> tuple[int, ...]:
        return tuple(component.component_id for component in self.components)

    @property
    def dc_table_ids(self) -> tuple[int, ...]:
        return tuple(component.dc_table_id for component in self.components)

    @property
    def ac_table_ids(self) -> tuple[int, ...]:
        return tuple(component.ac_table_id for component in self.components)

    @property
    def successive_approximation(self) -> int:
        return (self.successive_high << 4) | self.successive_low


@dataclass(frozen=True, slots=True)
class JpegDimensionEvidence:
    width: int
    height: int
    source: str
    mcu_count: int | None


@dataclass(frozen=True, slots=True)
class JpegHeaderTopology:
    insertion_offset: int
    frame: JpegFrame
    scan: JpegScan
    entropy: JpegEntropyRegion
    dimensions: JpegDimensionEvidence
    assumptions: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class JpegStructure:
    source: bytes
    data_length: int
    segments: tuple[JpegSegment, ...]
    frames: tuple[JpegFrame, ...]
    scans: tuple[JpegScan, ...]
    entropy_events: tuple[EntropyEvent, ...]
    issues: tuple[DamageIssue, ...]
    quantization_segments: tuple[JpegSegment, ...]
    huffman_segments: tuple[JpegSegment, ...]
    restart_interval: int | None
