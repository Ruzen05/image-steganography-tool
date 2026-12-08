"""Tests for LSB encoding/decoding, AES-GCM passphrase protection, files, API, and CLI."""

from __future__ import annotations

from io import BytesIO
from pathlib import Path

from fastapi.testclient import TestClient
from PIL import Image
from typer.testing import CliRunner

from image_steganography_tool.cli import app as cli_app
from image_steganography_tool.services.crypto import StegError
from image_steganography_tool.services.lsb import (
    calculate_capacity,
    decode_image_bytes,
    encode_image_bytes,
    extract_lsb_plane,
)
from image_steganography_tool.web import create_web_app


def _make_cover_png(width: int = 128, height: int = 128, mode: str = "RGB") -> bytes:
    img = Image.new(mode, (width, height), (45, 90, 140) if mode == "RGB" else (45, 90, 140, 255))
    buf = BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def test_encrypted_scattered_text_roundtrip_and_wrong_password() -> None:
    cover = _make_cover_png(128, 128, "RGB")
    secret = "Secret rendezvous at midnight on channel 11!"

    stego_png, cap, framed_len, dist = encode_image_bytes(
        cover_bytes=cover,
        payload=secret.encode("utf-8"),
        password="correct-horse-battery",
        lsb_bits=1,
    )
    assert framed_len <= cap.max_raw_bytes
    assert dist.psnr_db >= 50.0

    # Wrong password must fail cleanly
    try:
        decode_image_bytes(stego_png, password="wrong-password")
        raised = False
    except StegError:
        raised = True
    assert raised is True

    extracted = decode_image_bytes(stego_png, password="correct-horse-battery")
    assert extracted.kind == "text"
    assert extracted.encrypted is True
    assert extracted.as_text() == secret


def test_two_bit_lsb_file_embedding_capacity_and_lsb_plane(tmp_path: Path) -> None:
    cover_path = tmp_path / "cover.png"
    cover_path.write_bytes(_make_cover_png(64, 64, "RGBA"))
    secret_bin = tmp_path / "payload.bin"
    secret_bin.write_bytes(b"\x00\xff" * 200)
    stego_path = tmp_path / "stego.png"

    with Image.open(cover_path) as im:
        cap = calculate_capacity(im, lsb_bits=2)
        assert cap.max_raw_bytes == (64 * 64 * 4 * 2) // 8

    runner = CliRunner()
    res_hide = runner.invoke(
        cli_app,
        [
            "hide",
            str(cover_path),
            str(stego_path),
            "--file",
            str(secret_bin),
            "--lsb-bits",
            "2",
        ],
    )
    assert res_hide.exit_code == 0

    out_bin = tmp_path / "recovered.bin"
    res_ext = runner.invoke(cli_app, ["extract", str(stego_path), "-o", str(out_bin)])
    assert res_ext.exit_code == 0
    assert out_bin.read_bytes() == secret_bin.read_bytes()

    plane_bytes = extract_lsb_plane(stego_path.read_bytes())
    assert plane_bytes[:8] == b"\x89PNG\r\n\x1a\n"


def test_capacity_overflow_and_web_api() -> None:
    tiny_cover = _make_cover_png(8, 8, "RGB")
    try:
        encode_image_bytes(tiny_cover, b"A" * 500, compress=False)
        raised = False
    except StegError:
        raised = True
    assert raised is True

    client = TestClient(create_web_app())
    cover = _make_cover_png(96, 96, "RGB")
    enc = client.post(
        "/api/encode",
        files={"image": ("cover.png", cover, "image/png")},
        data={"message": "hello stego API", "password": "pw123", "lsb_bits": "1"},
    )
    assert enc.status_code == 200
    import base64

    stego_bytes = base64.b64decode(enc.json()["stego_png_base64"])
    dec = client.post(
        "/api/decode",
        files={"image": ("stego.png", stego_bytes, "image/png")},
        data={"password": "pw123"},
    )
    assert dec.status_code == 200
    assert dec.json()["text"] == "hello stego API"
