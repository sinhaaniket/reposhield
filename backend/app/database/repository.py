"""Persistence layer for audit metadata, findings, reports, and traces."""

from __future__ import annotations

from typing import Any, Protocol

from pymongo import MongoClient
from pymongo.errors import PyMongoError

from app.config.logging import get_logger, log_event
from app.config.settings import Settings, get_settings

logger = get_logger(__name__)


class AuditRepository(Protocol):
    def save_audit(self, document: dict[str, Any]) -> None: ...
    def get_audit(self, audit_id: str) -> dict[str, Any] | None: ...
    def list_audits(self, limit: int = 20) -> list[dict[str, Any]]: ...
    def health_check(self) -> dict[str, Any]: ...


class InMemoryAuditRepository:
    """In-memory repository strictly for isolated unit tests and dev without MongoDB URI."""

    def __init__(self, reason: str = "in_memory") -> None:
        self._store: dict[str, dict[str, Any]] = {}
        self._reason = reason

    def save_audit(self, document: dict[str, Any]) -> None:
        audit_id = str(document["audit_id"])
        self._store[audit_id] = dict(document)

    def get_audit(self, audit_id: str) -> dict[str, Any] | None:
        doc = self._store.get(audit_id)
        return dict(doc) if doc is not None else None

    def list_audits(self, limit: int = 20) -> list[dict[str, Any]]:
        docs = sorted(
            self._store.values(),
            key=lambda d: str(d.get("created_at", "")),
            reverse=True,
        )
        return [dict(d) for d in docs[:limit]]

    def health_check(self) -> dict[str, Any]:
        return {
            "backend": "in_memory",
            "connected": True,
            "configured": False,
            "note": self._reason,
            "audit_count": len(self._store),
        }


class MongoAuditRepository:
    """MongoDB Atlas repository backed by pymongo."""

    def __init__(
        self,
        uri: str,
        db_name: str = "reposhield",
        connect_timeout_ms: int = 5000,
    ) -> None:
        self._db_name = db_name
        self._client: MongoClient[dict[str, Any]] = MongoClient(
            uri,
            serverSelectionTimeoutMS=connect_timeout_ms,
            connectTimeoutMS=connect_timeout_ms,
        )
        self._collection = self._client[db_name]["audits"]
        try:
            self._collection.create_index("audit_id", unique=True)
            self._collection.create_index("created_at")
        except PyMongoError as exc:
            log_event(
                logger,
                30,
                "Could not ensure MongoDB indexes at init time",
                error_message=str(exc),
            )

    def save_audit(self, document: dict[str, Any]) -> None:
        audit_id = str(document["audit_id"])
        payload = {k: v for k, v in document.items() if k != "_id"}
        self._collection.replace_one({"audit_id": audit_id}, payload, upsert=True)

    def get_audit(self, audit_id: str) -> dict[str, Any] | None:
        doc = self._collection.find_one({"audit_id": audit_id}, {"_id": 0})
        return doc

    def list_audits(self, limit: int = 20) -> list[dict[str, Any]]:
        cursor = self._collection.find({}, {"_id": 0}).sort("created_at", -1).limit(limit)
        return list(cursor)

    def health_check(self) -> dict[str, Any]:
        try:
            self._client.admin.command("ping")
            return {
                "backend": "mongodb",
                "database": self._db_name,
                "configured": True,
                "connected": True,
            }
        except PyMongoError as exc:
            return {
                "backend": "mongodb",
                "database": self._db_name,
                "configured": True,
                "connected": False,
                "error": str(exc),
            }


def create_audit_repository(settings: Settings | None = None) -> AuditRepository:
    """Create MongoDB Atlas repo when configured; otherwise fall back with explicit status."""
    cfg = settings or get_settings()
    if cfg.mongodb_configured:
        return MongoAuditRepository(
            uri=cfg.mongodb_uri.get_secret_value(),
            db_name=cfg.mongodb_db_name,
            connect_timeout_ms=cfg.mongodb_connect_timeout_ms,
        )
    return InMemoryAuditRepository(reason="MONGODB_URI not configured; using ephemeral in-memory store")
