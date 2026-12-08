"""Typer + Rich CLI for hiding and extracting messages/files in images."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated

import typer
import uvicorn
from PIL import Image
from rich.console import Console
from rich.table import Table

from image_steganography_tool.services.crypto import StegError
from image_steganography_tool.services.lsb import (
    calculate_capacity,
    decode_image_bytes,
    extract_lsb_plane,
    hide_into_file,
    measure_channel_distortion,
)
from image_steganography_tool.web import create_web_app

app = typer.Typer(
    name="stegtool",
    help="Hide and extract encrypted messages or files inside lossless images.",
    no_args_is_help=True,
)
console = Console()


@app.command()
def hide(
    cover: Annotated[Path, typer.Argument(help="Cover image path (PNG/BMP/TIFF)")],
    output: Annotated[Path, typer.Argument(help="Destination stego PNG path")],
    message: Annotated[str | None, typer.Option("-m", "--message", help="Secret text")] = None,
    input_file: Annotated[
        Path | None, typer.Option("-f", "--file", help="Binary file to embed")
    ] = None,
    password: Annotated[str | None, typer.Option("-p", "--password")] = None,
    lsb_bits: Annotated[int, typer.Option(help="LSB bits per channel (1 or 2)")] = 1,
) -> None:
    """Embed a secret message or file inside a cover image."""
    try:
        res = hide_into_file(
            cover_path=cover,
            output_path=output,
            text=message,
            input_file=input_file,
            password=password,
            lsb_bits=lsb_bits,
        )
    except StegError as exc:
        console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(code=1) from exc

    console.print(
        f"[green]Embedded {res.original_bytes} B[/green] ({res.framed_bytes} B framed, "
        f"{res.utilization_pct}% capacity) into {res.output_path} "
        f"[PSNR: {res.psnr_db:.2f} dB]"
    )


@app.command()
def extract(
    stego: Annotated[Path, typer.Argument(help="Stego PNG image path")],
    password: Annotated[str | None, typer.Option("-p", "--password")] = None,
    output: Annotated[Path | None, typer.Option("-o", "--output")] = None,
) -> None:
    """Extract hidden text or binary attachment from a stego image."""
    try:
        payload = decode_image_bytes(stego.read_bytes(), password=password)
    except StegError as exc:
        console.print(f"[red]Extraction failed:[/red] {exc}")
        raise typer.Exit(code=1) from exc

    if output is not None:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_bytes(payload.data)
        console.print(f"[green]Wrote {len(payload.data)} B[/green] to {output}")
    elif payload.kind == "text":
        console.print(payload.as_text())
    else:
        dest = Path(payload.filename or "extracted.bin")
        dest.write_bytes(payload.data)
        console.print(f"[green]Extracted file[/green] to {dest}")


@app.command()
def capacity(
    image: Annotated[Path, typer.Argument(help="Cover image path")],
    lsb_bits: Annotated[int, typer.Option()] = 1,
) -> None:
    """Inspect payload storage capacity of an image."""
    with Image.open(image) as im:
        cap = calculate_capacity(im, lsb_bits=lsb_bits)
    table = Table(title=f"Capacity: {image.name}")
    table.add_column("Metric", style="cyan")
    table.add_column("Value", justify="right")
    table.add_row("Dimensions", f"{cap.width} x {cap.height} ({cap.mode})")
    table.add_row("LSB Bits", str(cap.lsb_bits))
    table.add_row("Max Raw Bytes", f"{cap.max_raw_bytes:,}")
    table.add_row("Usable Payload", f"{cap.usable_payload_bytes:,} B")
    console.print(table)


@app.command()
def analyze(
    cover: Annotated[Path, typer.Argument(help="Original cover image")],
    stego: Annotated[Path, typer.Argument(help="Stego image to compare")],
    lsb_plane_out: Annotated[Path | None, typer.Option()] = None,
) -> None:
    """Measure MSE/PSNR distortion between cover and stego images and export LSB bit-plane."""
    c_img = Image.open(cover).convert("RGB")
    s_img = Image.open(stego).convert("RGB")
    dist = measure_channel_distortion(c_img.tobytes(), s_img.tobytes())
    console.print(
        f"MSE: [cyan]{dist.mse}[/cyan] | PSNR: [green]{dist.psnr_db} dB[/green] | "
        f"Modified channels: {dist.changed_channels}/{dist.total_channels}"
    )
    if lsb_plane_out is not None:
        lsb_plane_out.parent.mkdir(parents=True, exist_ok=True)
        lsb_plane_out.write_bytes(extract_lsb_plane(stego.read_bytes()))
        console.print(f"Saved LSB bit-plane visualization to {lsb_plane_out}")


@app.command()
def serve(
    host: Annotated[str, typer.Option()] = "127.0.0.1",
    port: Annotated[int, typer.Option()] = 8000,
) -> None:
    """Start the FastAPI steganography studio web server."""
    uvicorn.run(create_web_app(), host=host, port=port)
