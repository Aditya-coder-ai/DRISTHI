"""Event Pipeline Manager for Person 3's Threat Intelligence Engine.

Serves as the central integration bridge between Person 2's IngestionService,
the database persistence layer, and Person 3's event consumer.
"""

from __future__ import annotations

from datetime import datetime, timezone
import logging
from typing import Any, Dict, List, Optional, Union
from sqlalchemy.orm import Session

from backend.app.models.event import AttackEvent
from backend.app.threat_intelligence.consumer import ThreatEventConsumer
from backend.app.threat_intelligence.normalizer import IntelligenceEventNormalizer
from backend.app.threat_intelligence.schemas import (
    ConsumerHealthStats,
    EventBatchResult,
    EventProcessingStatus,
    IntelligenceEvent,
)

logger = logging.getLogger("EventPipelineManager")


class EventPipelineManager:
    """Singleton orchestrator managing event consumption, normalization, and recovery."""

    _instance: Optional[EventPipelineManager] = None

    def __init__(self, consumer: Optional[ThreatEventConsumer] = None):
        self.consumer = consumer or ThreatEventConsumer()
        self.normalizer = IntelligenceEventNormalizer()

    @classmethod
    def get_instance(cls) -> EventPipelineManager:
        """Returns the global EventPipelineManager singleton instance."""
        if cls._instance is None:
            cls._instance = cls()
        return cls._instance

    @classmethod
    def set_instance(cls, manager: EventPipelineManager) -> None:
        """Sets or overrides the singleton instance (primarily for testing)."""
        cls._instance = manager

    # --------------------------------------------------------------------------
    # Ingestion Hooks & Consumption
    # --------------------------------------------------------------------------

    def ingest_raw_event(self, raw_item: Any, tenant_override: Optional[str] = None) -> EventProcessingStatus:
        """Normalizes and ingests a single raw telemetry event dictionary or model."""
        if raw_item is None:
            self.consumer.record_dead_letter(raw_item, "Cannot ingest None event payload")
            return EventProcessingStatus.FAILED

        if tenant_override and isinstance(raw_item, dict):
            raw_item = dict(raw_item)
            raw_item.setdefault("tenant_id", tenant_override)

        norm_event = self.normalizer.normalize(raw_item)
        if norm_event is None:
            self.consumer.record_dead_letter(raw_item, "Normalization failed or schema invalid")
            return EventProcessingStatus.FAILED

        return self.consumer.consume_event(norm_event)

    def ingest_raw_batch(
        self,
        payload: Union[Dict[str, Any], List[Dict[str, Any]], Any],
        tenant_override: Optional[str] = None,
    ) -> EventBatchResult:
        """Normalizes and ingests a single event or list of raw event payloads."""
        if isinstance(payload, dict):
            raw_items = [payload]
        elif isinstance(payload, list):
            raw_items = payload
        else:
            self.consumer.record_dead_letter(payload, "Payload is neither dictionary nor list")
            return EventBatchResult(
                total_received=1,
                failed_count=1,
                errors=["Payload must be an event dictionary or list of event dictionaries"],
            )

        result = EventBatchResult(total_received=len(raw_items))
        normalized_events: List[Optional[IntelligenceEvent]] = []

        for item in raw_items:
            if item is None:
                result.failed_count += 1
                result.errors.append("Null item in event batch")
                self.consumer.record_dead_letter(item, "Null item in batch")
                continue

            if tenant_override and isinstance(item, dict):
                item = dict(item)
                item.setdefault("tenant_id", tenant_override)

            norm = self.normalizer.normalize(item)
            if norm is None:
                result.failed_count += 1
                result.errors.append(f"Normalization failed for payload: {str(item)[:100]}")
                self.consumer.record_dead_letter(item, "Normalization failed")
                continue

            normalized_events.append(norm)

        # Dispatch normalized events to the consumer
        batch_res = self.consumer.consume_batch(normalized_events)

        result.total_processed = batch_res.total_processed
        result.duplicates_skipped = batch_res.duplicates_skipped
        result.failed_count += batch_res.failed_count
        result.errors.extend(batch_res.errors)
        result.processed_event_ids.extend(batch_res.processed_event_ids)

        return result

    # --------------------------------------------------------------------------
    # Database Replay & Disconnection Recovery
    # --------------------------------------------------------------------------

    def replay_from_database(
        self,
        db: Session,
        tenant_id: str,
        since_timestamp: Optional[datetime] = None,
        limit: int = 500,
    ) -> EventBatchResult:
        """Recovers and replays stored events from Person 2's database for a specific tenant.
        
        Guarantees strict tenant isolation by constraining query to tenant_id.
        """
        clean_tenant = tenant_id.strip()
        query = db.query(AttackEvent).filter(AttackEvent.tenant_id == clean_tenant)

        if since_timestamp:
            query = query.filter(AttackEvent.timestamp > since_timestamp)

        events = query.order_by(AttackEvent.timestamp.asc()).limit(limit).all()

        logger.info(
            "Replaying %d stored events from DB for tenant '%s' (since=%s)",
            len(events), clean_tenant, since_timestamp
        )

        return self.ingest_raw_batch(events, tenant_override=clean_tenant)

    # --------------------------------------------------------------------------
    # Operational Delegation
    # --------------------------------------------------------------------------

    def get_health_stats(self) -> ConsumerHealthStats:
        return self.consumer.get_health_stats()

    def flush(self) -> None:
        self.consumer.flush()

    def stop(self) -> None:
        self.consumer.stop()

    def start(self) -> None:
        self.consumer.start()

