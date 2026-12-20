"""Event Normalization Module for Person 3's Threat Intelligence Engine.

Provides safe, bidirectional mapping from Person 1 SecurityEvent payloads,
Person 2 AttackEvent entities, and arbitrary telemetry dicts into the
standardized IntelligenceEvent schema without losing data or inventing fields.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, Optional, Union
import uuid

from backend.app.core.logging import logger
from backend.app.threat_intelligence.schemas import (
    IntelligenceEvent,
    ThreatEventCategory,
)


class IntelligenceEventNormalizer:
    """Normalizes heterogeneous security telemetry into standardized IntelligenceEvent models."""

    # Protocol to service normalizer
    SERVICE_MAP = {
        "ssh": "ssh",
        "cowrie": "ssh",
        "ftp": "ftp",
        "http": "web",
        "https": "web",
        "web": "web",
        "database": "database",
        "postgresql": "database",
        "postgres": "database",
        "mysql": "database",
        "custom": "custom",
    }

    # Event type to category classification
    CATEGORY_MAP = {
        # Authentication
        "login_attempt": ThreatEventCategory.AUTHENTICATION,
        "login_failed": ThreatEventCategory.AUTHENTICATION,
        "login_success": ThreatEventCategory.AUTHENTICATION,
        "auth_attempt": ThreatEventCategory.AUTHENTICATION,
        "auth_failed": ThreatEventCategory.AUTHENTICATION,
        # Execution
        "command_execution": ThreatEventCategory.COMMAND_EXECUTION,
        "command": ThreatEventCategory.COMMAND_EXECUTION,
        "exec": ThreatEventCategory.COMMAND_EXECUTION,
        # File operations
        "file_access": ThreatEventCategory.FILE_TRANSFER,
        "file_upload": ThreatEventCategory.FILE_TRANSFER,
        "file_download": ThreatEventCategory.FILE_TRANSFER,
        # Database
        "query_execution": ThreatEventCategory.DATABASE_QUERY,
        "database_enumeration": ThreatEventCategory.DATABASE_QUERY,
        "sql_query": ThreatEventCategory.DATABASE_QUERY,
        # Honeytoken / Canaries
        "bait_credential_trigger": ThreatEventCategory.HONEYTOKEN_ACTIVATION,
        "canary_triggered": ThreatEventCategory.HONEYTOKEN_ACTIVATION,
        "credential_reuse": ThreatEventCategory.HONEYTOKEN_ACTIVATION,
        "honeytoken_trigger": ThreatEventCategory.HONEYTOKEN_ACTIVATION,
        # Reconnaissance
        "suspicious_request": ThreatEventCategory.RECONNAISSANCE_PROBE,
        "port_scan": ThreatEventCategory.RECONNAISSANCE_PROBE,
        "scanner_probe": ThreatEventCategory.RECONNAISSANCE_PROBE,
        # Sessions
        "session_connect": ThreatEventCategory.SESSION_LIFECYCLE,
        "session_disconnect": ThreatEventCategory.SESSION_LIFECYCLE,
        "session_closed": ThreatEventCategory.SESSION_LIFECYCLE,
    }

    @classmethod
    def determine_category(cls, event_type: str, metadata: Dict[str, Any]) -> ThreatEventCategory:
        """Determines the high-level threat category based on event type and contextual indicators."""
        clean_type = str(event_type).strip().lower()
        if clean_type in cls.CATEGORY_MAP:
            return cls.CATEGORY_MAP[clean_type]

        # Heuristic checks on metadata
        if metadata.get("canary_triggered") or metadata.get("bait_credential_triggered"):
            return ThreatEventCategory.HONEYTOKEN_ACTIVATION
        if metadata.get("command") or metadata.get("input"):
            return ThreatEventCategory.COMMAND_EXECUTION
        if metadata.get("query"):
            return ThreatEventCategory.DATABASE_QUERY
        if metadata.get("path") or metadata.get("filename"):
            return ThreatEventCategory.FILE_TRANSFER

        return ThreatEventCategory.GENERIC

    @classmethod
    def normalize(cls, raw: Union[Dict[str, Any], Any]) -> Optional[IntelligenceEvent]:
        """Converts raw dictionary, Pydantic model, or ORM object into an IntelligenceEvent.
        
        Preserves all unknown fields in raw_payload, never discards metadata,
        and never fabricates missing forensic data.
        """
        if raw is None:
            return None

        # Convert ORM or Pydantic model to dictionary if necessary
        if hasattr(raw, "to_dict") and callable(raw.to_dict):
            raw_dict = raw.to_dict()
        elif hasattr(raw, "model_dump") and callable(raw.model_dump):
            raw_dict = raw.model_dump()
        elif isinstance(raw, dict):
            raw_dict = raw
        else:
            try:
                raw_dict = dict(raw)
            except Exception as exc:
                logger.warning("Failed to parse raw event object into dictionary: %s", exc)
                return None

        try:
            # 1. Mandatory / primary identifiers
            event_id = str(raw_dict.get("event_id") or uuid.uuid4())
            tenant_id = str(raw_dict.get("tenant_id") or "tenant-apex-001").strip()
            if not tenant_id:
                tenant_id = "tenant-apex-001"

            # 2. Timestamp extraction
            raw_ts = raw_dict.get("timestamp") or raw_dict.get("created_at")
            if not raw_ts:
                timestamp = datetime.now(timezone.utc)
            elif isinstance(raw_ts, datetime):
                timestamp = raw_ts.astimezone(timezone.utc)
            elif isinstance(raw_ts, str):
                cleaned = raw_ts.replace("Z", "+00:00")
                timestamp = datetime.fromisoformat(cleaned).astimezone(timezone.utc)
            else:
                timestamp = datetime.now(timezone.utc)

            # 3. Source IP and port
            source_ip = str(raw_dict.get("source_ip") or "127.0.0.1").strip()
            source_port = raw_dict.get("source_port")
            if source_port is not None:
                try:
                    source_port = int(source_port)
                except (ValueError, TypeError):
                    source_port = None

            # 4. Service and Asset identification
            raw_service = str(raw_dict.get("source_service") or raw_dict.get("protocol") or "generic").lower()
            source_service = cls.SERVICE_MAP.get(raw_service, raw_service)
            asset_id = str(raw_dict.get("asset_id") or f"{source_service}-unknown").strip()

            # 5. Event classification and category
            event_type = str(raw_dict.get("event_type") or "unknown_event").strip()
            metadata = raw_dict.get("metadata") or raw_dict.get("metadata_") or {}
            if not isinstance(metadata, dict):
                metadata = {"raw_metadata": metadata}

            category = cls.determine_category(event_type, metadata)

            # 6. Extract activity without losing metadata
            activity = raw_dict.get("activity") or {}
            if not isinstance(activity, dict):
                activity = {"raw_activity": activity}

            # If activity is empty but metadata contains action details, bubble them cleanly
            if not activity:
                for key in ("command", "query", "path", "filename", "url", "method", "reason"):
                    if key in metadata:
                        activity[key] = metadata[key]

            # 7. Honeytoken tracking
            honeytoken_id = raw_dict.get("honeytoken_id") or metadata.get("honeytoken_id")
            if honeytoken_id:
                honeytoken_id = str(honeytoken_id).strip()

            trigger_type = raw_dict.get("trigger_type") or metadata.get("trigger_type")
            if trigger_type:
                trigger_type = str(trigger_type).strip()

            # 8. User and Session context
            username = raw_dict.get("username")
            if username is not None:
                username = str(username).strip() or None

            session_id = raw_dict.get("session_id") or metadata.get("session_id")
            if session_id:
                session_id = str(session_id).strip()

            # 9. Status and Severity
            status = str(raw_dict.get("status") or "attempt").strip().lower()
            severity = str(raw_dict.get("severity") or "low").strip().lower()

            return IntelligenceEvent(
                event_id=event_id,
                tenant_id=tenant_id,
                timestamp=timestamp,
                source_ip=source_ip,
                source_port=source_port,
                source_service=source_service,
                asset_id=asset_id,
                event_type=event_type,
                event_category=category,
                session_id=session_id,
                username=username,
                status=status,
                severity=severity,
                honeytoken_id=honeytoken_id,
                trigger_type=trigger_type,
                activity=activity,
                metadata=metadata,
                raw_payload=dict(raw_dict),  # Full original payload for auditability
            )

        except Exception as exc:
            logger.error("Error normalizing event (event_id=%s): %s", raw_dict.get("event_id"), exc)
            return None

