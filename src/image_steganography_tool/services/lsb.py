"""Lossless LSB steganography encoder, extractor, capacity, and PSNR analyzer."""

from __future__ import annotations

import math
import random
import struct
from io import BytesIO
from pathlib import Path
from typing import Literal

from PIL import Image

from image_steganography_tool.models import (
    DistortionReport,
    EncodeResult,
    ExtractedPayload,
    ImageCapacity,
)
from image_steganography_tool.services.crypto import (
    MAGIC,
    StegError,
    pack_payload,
    permutation_seed,
    unpack_payload,
)

HEADER_FRAME_BYTES = 13  # MAGIC(4) + flags(1) + len(4) + crc32(4)


def _normalize_image(img: Image.Image) -> Image.Image:
    if img.mode in {"RGB", "RGBA"}:
        return img.copy()
    return img.convert("RGB")


def _flatten_rgb_bytes(img: Image.Image) -> tuple[bytearray, int]:
    """Extract mutable RGB(A) channel bytes and channels count per pixel."""
    channels = 4 if img.mode == "RGBA" else 3
    raw = bytearray(img.tobytes())
    return raw, channels


def _channel_indices(total_channels: int, password: str | None) -> list[int]:
    indices = list(range(total_channels))
    seed = permutation_seed(password)
    if seed is not None:
        rng = random.Random(seed)
        rng.shuffle(indices)
    return indices


def calculate_capacity(image: Image.Image, lsb_bits: int = 1) -> ImageCapacity:
    """Calculate raw and usable byte capacity for a cover image."""
    if lsb_bits not in {1, 2}:
        raise StegError("lsb_bits must be 1 or 2")
    norm = _normalize_image(image)
    channels = 4 if norm.mode == "RGBA" else 3
    total_channels = norm.width * norm.height * channels
    max_raw = (total_channels * lsb_bits) // 8
    # Reserve frame header + small envelope overhead
    usable = max(0, max_raw - HEADER_FRAME_BYTES - 48)
    return ImageCapacity(
        width=norm.width,
        height=norm.height,
        mode=norm.mode,
        channels_used=channels,
        lsb_bits=lsb_bits,
        max_raw_bytes=max_raw,
        usable_payload_bytes=usable,
    )


def _bytes_to_chunks(data: bytes, bits_per_chunk: int) -> list[int]:
    chunks: list[int] = []
    mask = (1 << bits_per_chunk) - 1
    shift = 8 - bits_per_chunk
    for byte in data:
        pos = shift
        while pos >= 0:
            chunks.append((byte >> pos) & mask)
            pos -= bits_per_chunk
    return chunks


def _chunks_to_bytes(chunks: list[int], bits_per_chunk: int) -> bytes:
    out = bytearray()
    step = 8 // bits_per_chunk
    for i in range(0, len(chunks) - step + 1, step):
        val = 0
        for j in range(step):
            val = (val << bits_per_chunk) | chunks[i + j]
        out.append(val)
    return bytes(out)


def encode_image_bytes(
    cover_bytes: bytes,
    payload: bytes,
    kind: Literal["text", "file"] = "text",
    filename: str | None = None,
    password: str | None = None,
    lsb_bits: int = 1,
    compress: bool = True,
) -> tuple[bytes, ImageCapacity, int, DistortionReport]:
    """Embed text or binary payload into lossless PNG bytes and return stego PNG bytes."""
    cover_img = _normalize_image(Image.open(BytesIO(cover_bytes)))
    cap = calculate_capacity(cover_img, lsb_bits=lsb_bits)
    frame = pack_payload(
        payload,
        kind=kind,
        filename=filename,
        password=password,
        compress=compress,
    )
    if len(frame) > cap.max_raw_bytes:
        raise StegError(
            f"Payload requires {len(frame)} bytes, exceeding image capacity ({cap.max_raw_bytes} B)"
        )

    raw_channels, _ch = _flatten_rgb_bytes(cover_img)
    original_snapshot = bytes(raw_channels)
    chunks = _bytes_to_chunks(frame, lsb_bits)
    indices = _channel_indices(len(raw_channels), password=password)

    clear_mask = 0xFF ^ ((1 << lsb_bits) - 1)
    for chunk_val, idx in zip(chunks, indices, strict=False):
        raw_channels[idx] = (raw_channels[idx] & clear_mask) | chunk_val

    stego_img = Image.frombytes(cover_img.mode, cover_img.size, bytes(raw_channels))
    buf = BytesIO()
    stego_img.save(buf, format="PNG")
    dist = measure_channel_distortion(original_snapshot, bytes(raw_channels))
    return buf.getvalue(), cap, len(frame), dist


def decode_image_bytes(stego_bytes: bytes, password: str | None = None) -> ExtractedPayload:
    """Try 1-bit then 2-bit LSB extraction to recover hidden message/file."""
    stego_img = _normalize_image(Image.open(BytesIO(stego_bytes)))
    raw_channels, _ch = _flatten_rgb_bytes(stego_img)
    indices = _channel_indices(len(raw_channels), password=password)

    last_err: Exception | None = None
    for lsb_bits in (1, 2):
        mask = (1 << lsb_bits) - 1
        chunks_per_byte = 8 // lsb_bits
        header_chunks_needed = HEADER_FRAME_BYTES * chunks_per_byte
        if len(indices) < header_chunks_needed:
            continue

        hdr_chunks = [raw_channels[idx] & mask for idx in indices[:header_chunks_needed]]
        hdr_bytes = _chunks_to_bytes(hdr_chunks, lsb_bits)
        if hdr_bytes[:4] != MAGIC:
            continue

        _flags, body_len, _crc = struct.unpack("!BII", hdr_bytes[4:HEADER_FRAME_BYTES])
        total_bytes = HEADER_FRAME_BYTES + body_len
        total_chunks_needed = total_bytes * chunks_per_byte
        if total_chunks_needed > len(indices):
            last_err = StegError("Image truncated or insufficient pixels for payload.")
            continue

        all_chunks = [raw_channels[idx] & mask for idx in indices[:total_chunks_needed]]
        frame = _chunks_to_bytes(all_chunks, lsb_bits)
        try:
            data, kind, filename, encrypted, compressed = unpack_payload(frame, password=password)
            return ExtractedPayload(
                kind=kind,
                filename=filename,
                data=data,
                encrypted=encrypted,
                compressed=compressed,
            )
        except StegError as exc:
            last_err = exc

    if last_err is not None:
        raise last_err
    raise StegError("No valid hidden message found (wrong password or unembedded image).")


def measure_channel_distortion(cover_raw: bytes, stego_raw: bytes) -> DistortionReport:
    """Compute MSE, PSNR (dB), and modified channel count between equal-sized buffers."""
    total = min(len(cover_raw), len(stego_raw))
    if total == 0:
        return DistortionReport(mse=0.0, psnr_db=100.0, changed_channels=0, total_channels=0)

    sq_err = 0
    changed = 0
    for a, b in zip(cover_raw[:total], stego_raw[:total], strict=True):
        if a != b:
            changed += 1
            diff = a - b
            sq_err += diff * diff
    mse = sq_err / total
    psnr = 100.0 if mse == 0 else round(10.0 * math.log10((255.0 * 255.0) / mse), 2)
    return DistortionReport(
        mse=round(mse, 6),
        psnr_db=psnr,
        changed_channels=changed,
        total_channels=total,
    )


def extract_lsb_plane(image_bytes: bytes) -> bytes:
    """Amplify bit-0 LSB across RGB channels into high-contrast black/white PNG for analysis."""
    img = Image.open(BytesIO(image_bytes)).convert("RGB")
    raw = img.tobytes()
    amplified = bytes((b & 1) * 255 for b in raw)
    plane = Image.frombytes("RGB", img.size, amplified)
    out = BytesIO()
    plane.save(out, format="PNG")
    return out.getvalue()


def hide_into_file(
    cover_path: Path,
    output_path: Path,
    text: str | None = None,
    input_file: Path | None = None,
    password: str | None = None,
    lsb_bits: int = 1,
) -> EncodeResult:
    """High-level file wrapper embedding either text or an attachment into a cover image."""
    if text is None and input_file is None:
        raise StegError("Provide either text or input_file to hide.")
    if input_file is not None:
        payload = input_file.read_bytes()
        kind: Literal["text", "file"] = "file"
        fname: str | None = input_file.name
    else:
        assert text is not None
        payload = text.encode("utf-8")
        kind = "text"
        fname = None

    stego_png, cap, framed_len, dist = encode_image_bytes(
        cover_bytes=cover_path.read_bytes(),
        payload=payload,
        kind=kind,
        filename=fname,
        password=password,
        lsb_bits=lsb_bits,
    )
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_bytes(stego_png)
    util = round((framed_len / max(cap.max_raw_bytes, 1)) * 100.0, 2)
    return EncodeResult(
        output_path=str(output_path),
        payload_kind=kind,
        original_bytes=len(payload),
        framed_bytes=framed_len,
        capacity_bytes=cap.max_raw_bytes,
        utilization_pct=min(100.0, util),
        encrypted=bool(password),
        lsb_bits=lsb_bits,
        psnr_db=dist.psnr_db,
    )
