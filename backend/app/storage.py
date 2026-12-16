"""File storage for policy copies. Dev and tests use a local folder; Cloud Run uses a private GCS bucket.
Files are never served from a public URL: every download goes through the API, which checks sign-in and writes an audit entry."""
from __future__ import annotations

import re
from functools import lru_cache
from pathlib import Path
from typing import Protocol

from .config import get_settings


class BlobStore(Protocol):
    def put(self, key: str, data: bytes, mime_type: str) -> None: ...
    def get(self, key: str) -> bytes: ...
    def delete(self, key: str) -> None: ...


class LocalBlobStore:
    def __init__(self, root: Path):
        self.root = Path(root)

    def _path(self, key: str) -> Path:
        p = (self.root / key).resolve()
        if self.root.resolve() not in p.parents:
            raise ValueError("Invalid storage key.")
        return p

    def put(self, key: str, data: bytes, mime_type: str) -> None:
        p = self._path(key)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)

    def get(self, key: str) -> bytes:
        return self._path(key).read_bytes()

    def delete(self, key: str) -> None:
        self._path(key).unlink(missing_ok=True)


class GcsBlobStore:
    def __init__(self, bucket: str):
        from google.cloud import storage  # imported lazily so local runs need no Google credentials
        self._bucket = storage.Client().bucket(bucket)

    def put(self, key: str, data: bytes, mime_type: str) -> None:
        self._bucket.blob(key).upload_from_string(data, content_type=mime_type)

    def get(self, key: str) -> bytes:
        return self._bucket.blob(key).download_as_bytes()

    def delete(self, key: str) -> None:
        self._bucket.blob(key).delete()


@lru_cache
def get_store() -> BlobStore:
    s = get_settings()
    if s.storage_backend == "gcs":
        if not s.policy_bucket:
            raise RuntimeError("LEADBOX_POLICY_BUCKET must be set when LEADBOX_STORAGE_BACKEND=gcs.")
        return GcsBlobStore(s.policy_bucket)
    return LocalBlobStore(Path(s.storage_local_dir))


def policy_key(lead_id: str, sha256: str, file_name: str) -> str:
    safe = re.sub(r"[^A-Za-z0-9._-]+", "_", file_name)[:120] or "policy-copy"
    return f"policy/{lead_id}/{sha256[:16]}-{safe}"
