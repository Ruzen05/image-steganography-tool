# Changelog

## 0.1.0 - 2026-12-08

- Initial release of `image-steganography-tool`.
- Implemented lossless RGB/RGBA 1-bit and 2-bit LSB steganography with deterministic PRNG channel permutation.
- Added AES-GCM + PBKDF2-HMAC-SHA256 authenticated encryption, zlib compression, and CRC32 framing.
- Added capacity calculator, PSNR/MSE visual quality analyzer, LSB bit-plane visualizer, Rich CLI, and FastAPI studio API.
