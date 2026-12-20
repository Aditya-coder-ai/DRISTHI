"""Central Event Ingestion Pipeline Service."""

from typing import Any, Dict, List, Optional, Union
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from backend.app.core.logging import logger
from backend.app.integrations.person1_adapter import Person1SecurityEventAdapter
from backend.app.models.event import AttackEvent
from backend.app.models.honeytoken import Honeytoken
from backend.app.models.mitre import MitreMapping
from backend.app.schemas.event import IngestionResponse, AttackEventCreate
from backend.app.schemas.incident import AlertTier
from backend.app.services.alert_tiering_service import AlertTieringService
from backend.app.services.asset_service import AssetService
from backend.app.services.attacker_service import AttackerService
from backend.app.services.breadcrumb_service import BreadcrumbCorrelationService
from backend.app.services.incident_service import IncidentAggregationService
from backend.app.services.mitre_service import MitreService
from backend.app.services.session_service import SessionService
from backend.app.services.webhook_service import WebhookDeliveryService
from backend.app.websocket.manager import ws_manager


class IngestionService:
    """Orchestrates validation, deduplication, session correlation, MITRE mapping, and persistence."""

    def __init__(self, db: Session):
        self.db = db
        self.adapter = Person1SecurityEventAdapter()
        self.asset_service = AssetService(db)
        self.session_service = SessionService(db)
        self.attacker_service = AttackerService(db)
        self.breadcrumb_correlator = BreadcrumbCorrelationService(db)
        self.tiering_service = AlertTieringService(db)
        self.incident_service = IncidentAggregationService(db)

    def ingest_payload(self, payload: Union[Dict[str, Any], List[Dict[str, Any]]]) -> IngestionResponse:
        """Processes a single event or a batch of events with transactional safety."""
        if isinstance(payload, dict):
            raw_events = [payload]
        elif isinstance(payload, list):
            raw_events = payload
        else:
            return IngestionResponse(
                status="failed",
                processed=0,
                persisted=0,
                duplicates_skipped=0,
                errors=["Payload must be an event dictionary or list of event dictionaries"],
            )

        processed = 0
        persisted = 0
        duplicates_skipped = 0
        errors = []
        persisted_events = []
        persisted_full_events = []
        pending_incident_webhooks = []
        ws_frames = []

        for raw_item in raw_events:
            processed += 1
            # 1. Normalize and validate event outside the DB savepoint
            try:
                event_create: Optional[AttackEventCreate] = self.adapter.adapt(raw_item)
            except Exception as exc:
                logger.warning("Adapter rejected event item #%d: %s", processed, exc)
                errors.append(f"Item #{processed}: Invalid event payload could not be normalized")
                continue

            if not event_create:
                errors.append(f"Item #{processed}: Invalid event payload could not be normalized")
                continue

            # 2. Check for deduplication by event_id
            existing = self.db.query(AttackEvent).filter(
                AttackEvent.event_id == event_create.event_id
            ).first()
            if existing:
                duplicates_skipped += 1
                continue

            # 3-6. Isolate each item inside a savepoint so a failing item rolls back only itself.
            item_ws_frames: List[Dict[str, Any]] = []
            item_webhooks: List[Dict[str, Any]] = []
            item_full_dict: Optional[Dict[str, Any]] = None
            item_summary: Optional[Dict[str, Any]] = None

            try:
                with self.db.begin_nested():
                    # 3. Update or create Attacker Profile
                    attacker_profile = self.attacker_service.update_attacker_profile(event_create)

                    # 4. Ensure deceptive asset is registered (flush inside item savepoint)
                    self.asset_service.ensure_asset_registered(
                        asset_id=event_create.asset_id,
                        tenant_id=event_create.tenant_id,
                        source_service=event_create.source_service,
                        commit=False,
                    )

                    # 4b. If event references a honeytoken, update its trigger tracking
                    honeytoken_id = event_create.metadata.get("honeytoken_id")
                    if honeytoken_id:
                        token = self.db.query(Honeytoken).filter(
                            Honeytoken.token_id == str(honeytoken_id).strip(),
                            Honeytoken.tenant_id == event_create.tenant_id,
                        ).first()
                        if token:
                            token.trigger_count += 1
                            token.last_triggered_at = event_create.timestamp
                            if token.status == "active":
                                token.status = "triggered"
                            token.updated_at = event_create.timestamp

                    # 5. Correlate or create Attacker Session
                    session = self.session_service.get_or_create_session(
                        event_create, attacker_id=attacker_profile.attacker_id
                    )
                    event_create.session_id = session.session_id

                    # 6. Persist Attack Event
                    event_model = AttackEvent(
                        event_id=event_create.event_id,
                        tenant_id=event_create.tenant_id,
                        session_id=event_create.session_id,
                        source_ip=event_create.source_ip,
                        source_port=event_create.source_port,
                        source_service=event_create.source_service,
                        asset_id=event_create.asset_id,
                        event_type=event_create.event_type,
                        username=event_create.username,
                        severity=event_create.severity,
                        status=event_create.status,
                        timestamp=event_create.timestamp,
                        activity=event_create.activity,
                        metadata_=event_create.metadata,
                    )
                    self.db.add(event_model)
                    self.db.flush()

                    # 6a. Apply evidence-based MITRE ATT&CK mappings
                    mitre_items = MitreService.classify_event(event_create)
                    for m_item in mitre_items:
                        mitre_model = MitreMapping(
                            event_id=event_create.event_id,
                            technique_id=m_item.technique_id,
                            technique_name=m_item.technique_name,
                            tactic=m_item.tactic,
                            confidence=m_item.confidence,
                            evidence=m_item.evidence,
                        )
                        self.db.add(mitre_model)

                    item_full_dict = event_model.to_dict()
                    item_summary = {
                        "event_id": event_create.event_id,
                        "tenant_id": event_create.tenant_id,
                        "event_type": event_create.event_type,
                        "severity": event_create.severity,
                    }

                    # 6b. Evaluate Cross-Service Breadcrumb Lateral Movement Correlation
                    incidents = self.breadcrumb_correlator.correlate_event(
                        target_event=event_model,
                        attacker_profile=attacker_profile,
                        session=session,
                    )

                    # 6c. Score event (1-100) and aggregate into evolving Incident timeline
                    assessment = self.tiering_service.score_event(event_model)
                    agg = self.incident_service.aggregate_event(event_model, assessment)

                    if agg.should_dispatch_webhook and agg.incident is not None:
                        item_webhooks.append({
                            "incident_id": agg.incident.id,
                            "event_id": event_model.event_id,
                            "tier": agg.webhook_tier or agg.incident.severity,
                            "event_name": agg.webhook_event_name or "incident.escalated",
                        })

                    # 7. Queue real-time WebSocket frames (suppress raw NOISE event spam)
                    if assessment.tier != AlertTier.NOISE:
                        item_ws_frames.append({
                            "type": "NEW_EVENT",
                            "data": {
                                "event_id": event_model.event_id,
                                "tenant_id": event_model.tenant_id,
                                "session_id": event_model.session_id,
                                "incident_id": event_model.incident_id,
                                "source_service": event_model.source_service,
                                "asset_id": event_model.asset_id,
                                "source_ip": event_model.source_ip,
                                "event_type": event_model.event_type,
                                "username": event_model.username,
                                "severity": event_model.severity,
                                "threat_score": event_model.threat_score,
                                "alert_tier": event_model.alert_tier,
                                "timestamp": event_create.timestamp.isoformat(),
                            }
                        })

                    if agg.incident is not None and agg.action in ("created", "updated"):
                        item_ws_frames.append({
                            "type": f"incident.{agg.action}",
                            "data": agg.incident.to_dict(),
                        })

                    lm_list = (event_model.metadata_ or {}).get("lateral_movement_incidents") or []
                    lm_by_id = {entry["incident_id"]: entry for entry in lm_list if "incident_id" in entry}
                    primary_lm = (event_model.metadata_ or {}).get("lateral_movement") or {}
                    for inc in incidents:
                        lm_info = lm_by_id.get(inc.incident_id, primary_lm)
                        item_ws_frames.append({
                            "type": "LATERAL_MOVEMENT_DETECTED",
                            "data": {
                                "incident_id": inc.incident_id,
                                "tenant_id": inc.tenant_id,
                                "breadcrumb_link_id": inc.breadcrumb_link_id,
                                "honeytoken_id": inc.honeytoken_id,
                                "token_value_masked": lm_info.get("token_value_masked"),
                                "source_asset_id": inc.source_asset_id,
                                "target_asset_id": inc.target_asset_id,
                                "source_event_id": inc.source_event_id,
                                "target_event_id": inc.target_event_id,
                                "source_ip": inc.source_ip,
                                "source_session_id": inc.source_session_id,
                                "target_session_id": inc.target_session_id,
                                "correlation_match_type": inc.correlation_match_type,
                                "placement_path": inc.placement_path,
                                "severity": inc.severity,
                                "mitre_techniques": inc.mitre_techniques or [],
                                "kill_chain_summary": inc.kill_chain_summary,
                                "detected_at": inc.detected_at.isoformat() if inc.detected_at else None,
                            },
                        })

                persisted += 1
                if item_full_dict is not None:
                    persisted_full_events.append(item_full_dict)
                if item_summary is not None:
                    persisted_events.append(item_summary)
                pending_incident_webhooks.extend(item_webhooks)
                ws_frames.extend(item_ws_frames)

            except IntegrityError as exc:
                # Savepoint already rolled back; treat duplicate event_id races as skipped.
                already_exists = (
                    self.db.query(AttackEvent.event_id)
                    .filter(AttackEvent.event_id == event_create.event_id)
                    .first()
                )
                if already_exists:
                    duplicates_skipped += 1
                else:
                    logger.error("Integrity error persisting event item #%d: %s", processed, exc)
                    errors.append(f"Item #{processed}: Event persistence failed due to integrity constraint")
            except Exception as exc:
                # Savepoint already rolled back; do not leak exception text or SQL to clients.
                logger.error("Error processing event item #%d: %s", processed, exc)
                errors.append(f"Item #{processed}: Event processing failed")

        # Commit all persisted operations atomically (skipping DB write if nothing persisted)
        if persisted > 0:
            try:
                self.db.commit()
            except Exception as exc:
                self.db.rollback()
                logger.error("Failed to commit batch ingestion transaction: %s", exc)
                return IngestionResponse(
                    status="failed",
                    processed=processed,
                    persisted=0,
                    duplicates_skipped=duplicates_skipped,
                    errors=["Database transaction commit failed"],
                )

        # 7b. Broadcast committed real-time updates safely
        for frame in ws_frames:
            try:
                ws_manager.broadcast_sync(frame)
            except Exception as ws_exc:
                logger.debug("WebSocket broadcast failed safely: %s", ws_exc)

        # 8. Trigger non-blocking deduplicated incident webhooks only on threshold crossing / escalation
        for dispatch_req in pending_incident_webhooks:
            try:
                WebhookDeliveryService.dispatch_incident_async(dispatch_req)
            except Exception as w_exc:
                logger.error("Webhook dispatch failed safely: %s", w_exc)

        # 9. Feed committed events to Person 3's Threat Intelligence Event Pipeline
        if persisted_full_events:
            try:
                from backend.app.threat_intelligence.pipeline import EventPipelineManager
                EventPipelineManager.get_instance().ingest_raw_batch(persisted_full_events)
            except Exception as pi_exc:
                logger.error("Threat intelligence pipeline ingestion hook error: %s", pi_exc)

        logger.info(
            "Batch ingestion finished: processed=%d, persisted=%d, duplicates_skipped=%d, errors=%d",
            processed, persisted, duplicates_skipped, len(errors)
        )
        response_status = (
            "success"
            if not errors
            else "partial_success"
            if persisted > 0
            else "failed"
        )
        return IngestionResponse(
            status=response_status,
            processed=processed,
            persisted=persisted,
            duplicates_skipped=duplicates_skipped,
            errors=errors,
        )

