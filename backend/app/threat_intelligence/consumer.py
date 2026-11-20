"""Threat Event Consumer & Pipeline Buffer for Person 3.

Provides reliable, thread-safe, tenant-isolated event ingestion, deduplication,
checkpoint tracking, and a decoupled subscriber interface for threat detection modules.
"""

from __future__ import annotations

from collections import OrderedDict, deque
from datetime import datetime, timezone
import logging
from threading import RLock
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from backend.app.threat_intelligence.schemas import (
    ConsumerHealthStats,
    EventBatchResult,
    EventProcessingStatus,
    IntelligenceEvent,
)

logger = logging.getLogger("ThreatEventConsumer")


class ThreatEventConsumer:
    """Thread-safe event consumption and dispatch engine with strict tenant isolation."""

    def __init__(self, max_queue_per_tenant: int = 10000, max_dedup_cache: int = 50000):
        self._lock = RLock()
        self._max_queue_per_tenant = max_queue_per_tenant
        self._max_dedup_cache = max_dedup_cache

        # Tenant-isolated event queues: tenant_id -> deque of IntelligenceEvent
        self._tenant_queues: Dict[str, deque[IntelligenceEvent]] = {}

        # Tenant-isolated checkpoints: tenant_id -> latest timestamp
        self._tenant_checkpoints: Dict[str, datetime] = {}

        # LRU deduplication cache: event_id -> arrival timestamp
        self._dedup_cache: OrderedDict[str, float] = OrderedDict()

        # Dead-letter queue for malformed items
        self._dead_letter_queue: deque[Dict[str, Any]] = deque(maxlen=1000)

        # Event listeners: List of (callback, optional tenant_id filter)
        self._listeners: List[Tuple[Callable[[IntelligenceEvent], None], Optional[str]]] = []

        # Operational metrics
        self._total_consumed = 0
        self._total_duplicates_skipped = 0
        self._total_errors = 0
        self._is_active = True

    # --------------------------------------------------------------------------
    # Lifecycle & Registration
    # --------------------------------------------------------------------------

    def subscribe(
        self,
        listener: Callable[[IntelligenceEvent], None],
        tenant_id: Optional[str] = None,
    ) -> None:
        """Registers an event subscriber callback for future detection/analysis modules.
        
        If tenant_id is specified, the subscriber only receives events for that tenant.
        If tenant_id is None, the subscriber receives all validated events.
        """
        with self._lock:
            self._listeners.append((listener, tenant_id.strip() if tenant_id else None))
            logger.info("Registered new event subscriber (tenant_filter=%s)", tenant_id)

    def unsubscribe_all(self) -> None:
        """Removes all registered listeners."""
        with self._lock:
            self._listeners.clear()

    # --------------------------------------------------------------------------
    # Ingestion & Dispatch
    # --------------------------------------------------------------------------

    def is_duplicate(self, event_id: str) -> bool:
        """Checks if an event has already been seen using the LRU cache."""
        with self._lock:
            if event_id in self._dedup_cache:
                self._dedup_cache.move_to_end(event_id)
                return True
            return False

    def _mark_seen(self, event_id: str) -> None:
        """Records event_id in bounded LRU deduplication cache."""
        with self._lock:
            self._dedup_cache[event_id] = datetime.now(timezone.utc).timestamp()
            if len(self._dedup_cache) > self._max_dedup_cache:
                self._dedup_cache.popitem(last=False)

    def consume_event(self, event: Optional[IntelligenceEvent]) -> EventProcessingStatus:
        """Ingests and validates a single normalized IntelligenceEvent.
        
        Enforces tenant isolation, idempotency, monotonic timestamp tracking,
        and dispatches to registered listeners.
        """
        if not self._is_active:
            logger.warning("Consumer is stopped; event rejected.")
            return EventProcessingStatus.FAILED

        if event is None:
            with self._lock:
                self._total_errors += 1
                self._dead_letter_queue.append({"error": "Event is None", "time": datetime.now(timezone.utc).isoformat()})
            return EventProcessingStatus.FAILED

        with self._lock:
            # 1. Deduplication check
            if self.is_duplicate(event.event_id):
                self._total_duplicates_skipped += 1
                return EventProcessingStatus.DUPLICATE

            self._mark_seen(event.event_id)

            # 2. Tenant isolation: isolate into tenant queue
            tenant_id = event.tenant_id
            if tenant_id not in self._tenant_queues:
                self._tenant_queues[tenant_id] = deque(maxlen=self._max_queue_per_tenant)

            self._tenant_queues[tenant_id].append(event)

            # 3. Monotonic high-water mark checkpoint tracking
            curr_checkpoint = self._tenant_checkpoints.get(tenant_id)
            if curr_checkpoint is None or event.timestamp > curr_checkpoint:
                self._tenant_checkpoints[tenant_id] = event.timestamp

            self._total_consumed += 1

        # 4. Dispatch to subscribers outside primary lock to prevent deadlocks
        self._notify_listeners(event)

        return EventProcessingStatus.PROCESSED

    def consume_batch(self, events: List[Optional[IntelligenceEvent]]) -> EventBatchResult:
        """Ingests a collection of IntelligenceEvents with transactional status tracking."""
        result = EventBatchResult(total_received=len(events))

        for evt in events:
            if evt is None:
                result.failed_count += 1
                result.errors.append("Encountered null event in batch")
                continue

            status = self.consume_event(evt)
            if status == EventProcessingStatus.PROCESSED:
                result.total_processed += 1
                result.processed_event_ids.append(evt.event_id)
            elif status == EventProcessingStatus.DUPLICATE:
                result.duplicates_skipped += 1
            else:
                result.failed_count += 1
                result.errors.append(f"Failed to process event {getattr(evt, 'event_id', 'unknown')}")

        return result

    def _notify_listeners(self, event: IntelligenceEvent) -> None:
        """Dispatches an event safely to registered subscribers with tenant filtering."""
        with self._lock:
            active_listeners = list(self._listeners)

        for callback, filter_tenant in active_listeners:
            if filter_tenant is not None and filter_tenant != event.tenant_id:
                continue

            try:
                callback(event)
            except Exception as exc:
                logger.error("Error executing subscriber callback for event %s: %s", event.event_id, exc, exc_info=True)
                with self._lock:
                    self._total_errors += 1

    # --------------------------------------------------------------------------
    # Tenant-Scoped Retrieval & Querying
    # --------------------------------------------------------------------------

    def get_tenant_events(
        self,
        tenant_id: str,
        limit: int = 100,
        since_timestamp: Optional[datetime] = None,
    ) -> List[IntelligenceEvent]:
        """Returns buffered events strictly belonging to the requested tenant.
        
        Guarantees zero cross-tenant contamination.
        """
        clean_tenant = tenant_id.strip()
        with self._lock:
            queue = self._tenant_queues.get(clean_tenant)
            if not queue:
                return []

            matched = []
            for evt in reversed(queue):
                if since_timestamp and evt.timestamp <= since_timestamp:
                    continue
                matched.append(evt)
                if len(matched) >= limit:
                    break

            return list(reversed(matched))

    def get_tenant_checkpoint(self, tenant_id: str) -> Optional[datetime]:
        """Returns the high-water mark timestamp for a given tenant."""
        with self._lock:
            return self._tenant_checkpoints.get(tenant_id.strip())

    def record_dead_letter(self, raw_item: Any, error_msg: str) -> None:
        """Saves a malformed payload into the dead-letter buffer for auditing."""
        with self._lock:
            self._total_errors += 1
            self._dead_letter_queue.append({
                "raw": str(raw_item),
                "error": error_msg,
                "recorded_at": datetime.now(timezone.utc).isoformat(),
            })

    def get_dead_letter_count(self) -> int:
        with self._lock:
            return len(self._dead_letter_queue)

    # --------------------------------------------------------------------------
    # Health, Monitoring & Teardown
    # --------------------------------------------------------------------------

    def get_health_stats(self) -> ConsumerHealthStats:
        """Calculates current operational telemetry for monitoring and health routes."""
        with self._lock:
            tenants = list(self._tenant_queues.keys())
            depths = {t: len(q) for t, q in self._tenant_queues.items()}
            last_ts = max(self._tenant_checkpoints.values()) if self._tenant_checkpoints else None

            return ConsumerHealthStats(
                status="healthy" if self._is_active else "stopped",
                active_tenants=tenants,
                queue_depths=depths,
                total_consumed=self._total_consumed,
                total_duplicates_skipped=self._total_duplicates_skipped,
                total_errors=self._total_errors,
                registered_subscribers=len(self._listeners),
                last_event_timestamp=last_ts,
            )

    def flush(self) -> None:
        """Clears all in-memory queues and state while keeping subscribers."""
        with self._lock:
            self._tenant_queues.clear()
            self._tenant_checkpoints.clear()
            self._dedup_cache.clear()
            self._dead_letter_queue.clear()
            self._total_consumed = 0
            self._total_duplicates_skipped = 0
            self._total_errors = 0

    def stop(self) -> None:
        """Gracefully halts event consumption."""
        with self._lock:
            self._is_active = False
            logger.info("ThreatEventConsumer stopped gracefully.")

    def start(self) -> None:
        """Resumes event consumption."""
        with self._lock:
            self._is_active = True
            logger.info("ThreatEventConsumer started.")

