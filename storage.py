"""S3-compatible object storage wrapper using boto3 (works with MinIO & AWS S3)."""

from dataclasses import dataclass
from datetime import datetime
from typing import Any

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError, EndpointConnectionError

from config import Settings


class StorageError(RuntimeError):
    """Raised when an object storage operation fails or MinIO is unreachable."""


@dataclass(frozen=True)
class StorageObject:
    """Metadata for a single object stored in a bucket."""

    key: str
    size_bytes: int
    last_modified: datetime | None = None
    etag: str | None = None


class S3StorageClient:
    """Thin, swappable S3/MinIO client built on top of boto3."""

    def __init__(self, settings: Settings, client: Any | None = None) -> None:
        """Initialize the S3 client from application settings.

        Args:
            settings: Loaded Settings with endpoint, credentials, and bucket name.
            client: Optional pre-built boto3-compatible client (useful for testing).
        """
        self.bucket_name = settings.bucket_name
        self.endpoint_url = settings.minio_endpoint
        self._client = client or boto3.client(
            "s3",
            endpoint_url=settings.minio_endpoint,
            aws_access_key_id=settings.access_key,
            aws_secret_access_key=settings.secret_key,
            config=Config(
                signature_version="s3v4",
                connect_timeout=5,
                read_timeout=15,
                retries={"max_attempts": 2},
            ),
        )

    def check_connection(self) -> tuple[bool, str]:
        """Verify connectivity to the storage endpoint and target bucket."""
        try:
            self._client.head_bucket(Bucket=self.bucket_name)
            return True, f"Connected to bucket '{self.bucket_name}'"
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "")
            if code in {"404", "NoSuchBucket"}:
                return (
                    False,
                    f"MinIO is reachable, but bucket '{self.bucket_name}' does not exist.",
                )
            return False, f"Storage error ({code}): {exc}"
        except (EndpointConnectionError, BotoCoreError) as exc:
            return (
                False,
                f"Cannot reach storage endpoint at {self.endpoint_url}: {exc}",
            )

    def ensure_bucket_exists(self) -> bool:
        """Ensure the configured bucket exists, creating it if missing.

        Returns:
            True if the bucket was newly created, False if it already existed.
        """
        try:
            self._client.head_bucket(Bucket=self.bucket_name)
            return False
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "")
            if code in {"404", "NoSuchBucket"}:
                try:
                    self._client.create_bucket(Bucket=self.bucket_name)
                    return True
                except (ClientError, BotoCoreError) as create_exc:
                    raise StorageError(
                        f"Failed to create bucket '{self.bucket_name}': {create_exc}"
                    ) from create_exc
            raise StorageError(
                f"Failed to inspect bucket '{self.bucket_name}': {exc}"
            ) from exc
        except (EndpointConnectionError, BotoCoreError) as exc:
            raise StorageError(
                f"Cannot connect to MinIO at {self.endpoint_url}. "
                "Verify MinIO is running and MINIO_ENDPOINT is correct."
            ) from exc

    def list_objects(self, prefix: str = "") -> list[StorageObject]:
        """List all non-folder objects currently present in the bucket."""
        objects: list[StorageObject] = []
        try:
            paginator = self._client.get_paginator("list_objects_v2")
            for page in paginator.paginate(Bucket=self.bucket_name, Prefix=prefix):
                for item in page.get("Contents", []):
                    key = item["Key"]
                    if key.endswith("/"):
                        continue
                    etag = item.get("ETag", "").strip('"') or None
                    objects.append(
                        StorageObject(
                            key=key,
                            size_bytes=int(item.get("Size", 0)),
                            last_modified=item.get("LastModified"),
                            etag=etag,
                        )
                    )
            return sorted(objects, key=lambda obj: obj.key)
        except (EndpointConnectionError, ClientError, BotoCoreError) as exc:
            raise StorageError(
                f"Failed to list objects in '{self.bucket_name}': {exc}"
            ) from exc

    def download_bytes(self, object_key: str) -> bytes:
        """Download the full byte payload of an object from the bucket."""
        try:
            response = self._client.get_object(Bucket=self.bucket_name, Key=object_key)
            body = response["Body"]
            try:
                return body.read()
            finally:
                body.close()
        except (EndpointConnectionError, ClientError, BotoCoreError) as exc:
            raise StorageError(
                f"Failed to download '{object_key}' from '{self.bucket_name}': {exc}"
            ) from exc

    def upload_bytes(self, object_key: str, data: bytes) -> None:
        """Upload raw bytes to an object key in the bucket."""
        try:
            self._client.put_object(
                Bucket=self.bucket_name, Key=object_key, Body=data
            )
        except (EndpointConnectionError, ClientError, BotoCoreError) as exc:
            raise StorageError(
                f"Failed to upload '{object_key}' to '{self.bucket_name}': {exc}"
            ) from exc

    def delete_object(self, object_key: str) -> None:
        """Delete an object from the bucket."""
        try:
            self._client.delete_object(Bucket=self.bucket_name, Key=object_key)
        except (EndpointConnectionError, ClientError, BotoCoreError) as exc:
            raise StorageError(
                f"Failed to delete '{object_key}' from '{self.bucket_name}': {exc}"
            ) from exc
