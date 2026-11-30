"""SHA-256 cryptographic hashing helpers."""

import hashlib
from typing import BinaryIO


def compute_sha256(data: bytes) -> str:
    """Compute the lowercase hexadecimal SHA-256 digest of raw bytes."""
    return hashlib.sha256(data).hexdigest()


def compute_sha256_stream(
    stream: BinaryIO, chunk_size: int = 65536
) -> tuple[str, int]:
    """Stream-hash a binary file-like object and return (sha256_hex, byte_count)."""
    digest = hashlib.sha256()
    total_bytes = 0
    while chunk := stream.read(chunk_size):
        digest.update(chunk)
        total_bytes += len(chunk)
    return digest.hexdigest(), total_bytes


def truncate_hash(hex_digest: str | None, length: int = 12) -> str:
    """Return a shortened hash representation for compact dashboard tables."""
    if not hex_digest:
        return "—"
    if len(hex_digest) <= length:
        return hex_digest
    return f"{hex_digest[:length]}..."
