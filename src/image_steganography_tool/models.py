"""Pydantic domain models for steganography encoding, capacity, and image distortion."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field


class ImageCapacity(BaseModel):
    """Payload storage capacity of an image under a given LSB bit-depth."""

    width: int
    height: int
    mode: str
    channels_used: int
    lsb_bits: int
    max_raw_bytes: int
    usable_payload_bytes: int


class EncodeResult(BaseModel):
    """Metadata returned after hiding a message or file inside a cover image."""

    output_path: str
    payload_kind: Literal["text", "file"]
    original_bytes: int
    framed_bytes: int
    capacity_bytes: int
    utilization_pct: float = Field(ge=0.0, le=100.0)
    encrypted: bool
    lsb_bits: int
    psnr_db: float


class ExtractedPayload(BaseModel):
    """Payload extracted from a stego image."""

    kind: Literal["text", "file"]
    filename: str | None = None
    data: bytes
    encrypted: bool
    compressed: bool

    def as_text(self) -> str:
        """Decode extracted bytes as UTF-8 text."""
        return self.data.decode("utf-8")


class DistortionReport(BaseModel):
    """Cover vs. stego image fidelity metrics."""

    mse: float
    psnr_db: float
    changed_channels: int
    total_channels: int
