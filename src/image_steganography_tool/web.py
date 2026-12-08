"""FastAPI steganography studio web interface and REST endpoints."""

from __future__ import annotations

import base64
from io import BytesIO
from typing import Annotated

from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.responses import HTMLResponse, Response
from PIL import Image

from image_steganography_tool.services.crypto import StegError
from image_steganography_tool.services.lsb import (
    calculate_capacity,
    decode_image_bytes,
    encode_image_bytes,
    extract_lsb_plane,
)


def create_web_app() -> FastAPI:
    """Create the FastAPI LSB Steganography studio app."""
    app = FastAPI(title="Image Steganography Tool", version="0.1.0")

    @app.get("/", response_class=HTMLResponse)
    def home() -> str:
        return (
            "<!doctype html><html><head><meta charset='utf-8'>"
            "<title>Image Steganography Studio</title>"
            "<style>body{font-family:system-ui,sans-serif;max-width:860px;margin:2rem auto;"
            "padding:0 1rem;background:#0f172a;color:#e2e8f0}.card{background:#1e293b;"
            "padding:1.25rem;border-radius:10px;margin:1rem 0}</style></head><body>"
            "<h1>Image Steganography Studio</h1>"
            "<div class='card'><p>Hide and extract AES-GCM encrypted text or files in "
            "lossless PNG/BMP images via <code>/api/encode</code>, <code>/api/decode</code>, "
            "<code>/api/capacity</code>, and <code>/api/lsb-plane</code>.</p></div></body></html>"
        )

    @app.post("/api/capacity")
    async def api_capacity(
        image: Annotated[UploadFile, File(...)],
        lsb_bits: Annotated[int, Form()] = 1,
    ) -> dict[str, object]:
        raw = await image.read()
        img = Image.open(BytesIO(raw))
        return calculate_capacity(img, lsb_bits=lsb_bits).model_dump(mode="json")

    @app.post("/api/encode")
    async def api_encode(
        image: Annotated[UploadFile, File(...)],
        message: Annotated[str, Form()],
        password: Annotated[str | None, Form()] = None,
        lsb_bits: Annotated[int, Form()] = 1,
    ) -> dict[str, object]:
        raw = await image.read()
        try:
            stego_png, cap, framed_len, dist = encode_image_bytes(
                cover_bytes=raw,
                payload=message.encode("utf-8"),
                kind="text",
                password=password or None,
                lsb_bits=lsb_bits,
            )
        except StegError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {
            "stego_png_base64": base64.b64encode(stego_png).decode("ascii"),
            "framed_bytes": framed_len,
            "capacity_bytes": cap.max_raw_bytes,
            "distortion": dist.model_dump(mode="json"),
        }

    @app.post("/api/decode")
    async def api_decode(
        image: Annotated[UploadFile, File(...)],
        password: Annotated[str | None, Form()] = None,
    ) -> dict[str, object]:
        raw = await image.read()
        try:
            extracted = decode_image_bytes(raw, password=password or None)
        except StegError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {
            "kind": extracted.kind,
            "filename": extracted.filename,
            "encrypted": extracted.encrypted,
            "compressed": extracted.compressed,
            "text": extracted.as_text() if extracted.kind == "text" else None,
            "data_base64": base64.b64encode(extracted.data).decode("ascii"),
        }

    @app.post("/api/lsb-plane")
    async def api_lsb_plane(image: Annotated[UploadFile, File(...)]) -> Response:
        raw = await image.read()
        plane_png = extract_lsb_plane(raw)
        return Response(content=plane_png, media_type="image/png")

    return app
