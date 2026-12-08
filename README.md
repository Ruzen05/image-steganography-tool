# image-steganography-tool

[![CI](https://github.com/Ruzen05/image-steganography-tool/actions/workflows/ci.yml/badge.svg)](https://github.com/Ruzen05/image-steganography-tool/actions/workflows/ci.yml)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)
![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)

A lossless RGB/RGBA Least Significant Bit (LSB) image steganography tool with AES-256-GCM authenticated encryption, PBKDF2-HMAC-SHA256 key derivation, passphrase-seeded PRNG pixel scattering, zlib compression, CRC32 framing, PSNR fidelity checks, and an LSB bit-plane analyzer.

## Architecture

```mermaid
flowchart LR
    Payload["Secret Text / File"] --> Frame["Metadata + zlib Compress + Optional AES-GCM + CRC32"]
    Frame --> BitSplit["Split into 1-bit / 2-bit Chunks"]
    Seed["SHA-256 Passphrase Seed"] --> Scatter["Deterministic Channel Permutation"]
    Cover["Lossless Cover Image (PNG/BMP)"] --> Embed["LSB Bit Injector"]
    BitSplit --> Embed
    Scatter --> Embed
    Embed --> Stego["Stego PNG + PSNR / MSE Report"]
```

## Features

- **Text & Arbitrary Binary Embedding**: Hide UTF-8 messages or binary files while preserving original filename metadata.
- **Passphrase Security & Scattering**: When a password is provided, payloads are encrypted with `AES-GCM` and scattered across pixel channels via a deterministic SHA-256 PRNG permutation.
- **Steganalysis Tools**: Calculate exact payload capacity, measure MSE / PSNR (dB) distortion, and amplify bit-0 LSB planes into visual black-and-white diagnostic PNGs.
- **CLI & FastAPI Studio**: Clean Typer + Rich commands alongside REST endpoints (`/api/capacity`, `/api/encode`, `/api/decode`, `/api/lsb-plane`).

## Quickstart

```bash
uv sync --dev

# Check cover image storage capacity
uv run stegtool capacity cover.png

# Hide an encrypted secret message
uv run stegtool hide cover.png secret.png -m "Top secret coordinates" -p "hunter2"

# Extract it back
uv run stegtool extract secret.png -p "hunter2"

# Launch the FastAPI stego studio
uv run stegtool serve
```

## Running Tests

```bash
uv run ruff check .
uv run ruff format --check .
uv run pytest -v
```
