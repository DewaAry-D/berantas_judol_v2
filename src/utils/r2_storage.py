"""Cloudflare R2 (S3-compatible private bucket) artifact upload and presigned URL helpers."""

from __future__ import annotations

import mimetypes
from pathlib import Path
from typing import Any

import boto3
from botocore.config import Config

from src.config import get_settings


def get_r2_client() -> Any:
    """Create a boto3 S3 client pointed at Cloudflare R2."""
    settings = get_settings()
    if not settings.R2_ACCOUNT_ID or not settings.R2_ACCESS_KEY_ID or not settings.R2_SECRET_ACCESS_KEY:
        raise RuntimeError("Kredensial R2 (R2_ACCOUNT_ID / ACCESS_KEY / SECRET_KEY) belum diisi di .env")
    endpoint = f"https://{settings.R2_ACCOUNT_ID}.r2.cloudflarestorage.com"
    return boto3.client(
        "s3",
        endpoint_url=endpoint,
        aws_access_key_id=settings.R2_ACCESS_KEY_ID,
        aws_secret_access_key=settings.R2_SECRET_ACCESS_KEY,
        region_name="auto",
        config=Config(signature_version="s3v4"),
    )


def _guess_content_type(file_path: Path) -> str:
    ctype, _ = mimetypes.guess_type(str(file_path))
    if ctype:
        return ctype
    if file_path.suffix.lower() == ".json":
        return "application/json"
    if file_path.suffix.lower() == ".pdf":
        return "application/pdf"
    return "application/octet-stream"


def upload_cluster_artifacts(
    seed_domain: str,
    local_dir: Path,
    *,
    s3_client: Any | None = None,
) -> dict[str, Any]:
    """Upload raw evidence and final dossier artifacts for `seed_domain` to Private R2."""
    settings = get_settings()
    client = s3_client or get_r2_client()
    bucket = settings.R2_BUCKET
    base_prefix = f"{settings.R2_PREFIX.strip('/')}/{seed_domain}"

    uploaded_keys: list[str] = []
    r2_pdf_key: str | None = None
    r2_raw_prefix = f"{base_prefix}/raw/"

    if not local_dir.exists():
        raise FileNotFoundError(f"Direktori bukti lokal tidak ditemukan: {local_dir}")

    # Upload top-level files + raw/ subfolder
    for file_path in sorted(local_dir.rglob("*")):
        if not file_path.is_file():
            continue
        rel = file_path.relative_to(local_dir).as_posix()
        # Skip transient AI cache from R2 archival unless needed
        if rel.startswith("cache/"):
            continue
        key = f"{base_prefix}/{rel}"
        client.upload_file(
            str(file_path),
            bucket,
            key,
            ExtraArgs={"ContentType": _guess_content_type(file_path)},
        )
        uploaded_keys.append(key)
        if rel == "dossier.pdf":
            r2_pdf_key = key

    return {
        "bucket": bucket,
        "r2_pdf_key": r2_pdf_key,
        "r2_raw_prefix": r2_raw_prefix,
        "uploaded_keys": uploaded_keys,
    }


def generate_presigned_zip_url(
    key: str,
    *,
    expires_in: int = 900,
    s3_client: Any | None = None,
) -> str:
    """Generate a short-lived presigned GET URL for a private R2 object."""
    settings = get_settings()
    client = s3_client or get_r2_client()
    return str(
        client.generate_presigned_url(
            "get_object",
            Params={"Bucket": settings.R2_BUCKET, "Key": key},
            ExpiresIn=expires_in,
        )
    )
