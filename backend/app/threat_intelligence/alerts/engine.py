"""Alert Generation and Deduplication Engine for Person 3."""

from datetime import datetime, timezone, timedelta
import logging
from typing import Any, Dict, List, Optional
import uuid
from sqlalchemy.orm import Session

from backend.app.models.alert import SecurityAlert
from backend.app.threat_intelligence.detection.schemas import DetectionResult
from backend.app.threat_intelligence.mitre.mapper import MitreTechniqueMatch
from backend.app.threat_intelligence.risk.scorer import DynamicRiskScorer, ScoreBreakdown
from backend.app.websocket.manager import ws_manager

logger = logging.getLogger("AlertGenerationEngine")


class AlertGenerationEngine:
    """Generates, deduplicates, groups, and dispatches structured security alerts."""

    RECOMMENDED_ACTIONS = {
        "SSH": [
            "Block source IP at edge firewall or security group.",
            "Inspect Cowrie HoneyFS command audit logs for harvested credentials.",
            "Verify real SSH bastion host key rotation.",
        ],
        "FTP": [
            "Quarantine IP from perimeter FTP ingress.",
            "Audit download attempts against corporate canary file inventory.",
            "Verify file permissions on real internal file servers.",
        ],
        "HTTP": [
            "Add source IP to Web Application Firewall (WAF) blocklist.",
            "Inspect probe paths for targeted zero-day scanner patterns.",
            "Check ingress reverse proxy logs for concurrent traffic.",
        ],
        "DATABASE": [
            "Block IP access to database listeners (5432 / 3306).",
            "Verify production database isolation from deception subnet.",
            "Rotate any decoy credentials queried by the adversary.",
        ],
        "HONEYTOKEN": [
            "CRITICAL: Immediate Incident Response required.",
            "Revoke triggered canary credentials across IAM and Active Directory.",
            "Trace initial honeypot breach point where credentials were planted.",
            "Initiate credential rotation protocol immediately.",
        ],
    }

    def __init__(self, grouping_window_minutes: int = 5):
        self.grouping_window_minutes = grouping_window_minutes
        # In-memory alert cache: key = f"{tenant_id}:{source_ip}:{category}" -> alert_dict
        self._active_alerts: Dict[str, Dict[str, Any]] = {}

    def generate_alert(
        self,
        detection: DetectionResult,
        score_breakdown: ScoreBreakdown,
        mitre_matches: Optional[List[MitreTechniqueMatch]] = None,
        db: Optional[Session] = None,
    ) -> Dict[str, Any]:
        """Creates or groups a security alert and pushes to database & WebSockets."""
        tenant_id = detection.tenant_id
        source_ip = detection.source_ip
        category = detection.detection_category.upper()
        now = detection.timestamp
        cutoff = now - timedelta(minutes=self.grouping_window_minutes)

        key = f"{tenant_id}:{source_ip}:{category}"
        existing = self._active_alerts.get(key)

        techniques_data = [
            {
                "technique_id": m.technique_id,
                "name": m.technique_name,
                "tactic": m.tactic,
                "confidence": m.confidence,
            }
            for m in (mitre_matches or [])
        ]

        # 1. Alert Deduplication / Grouping
        if existing and datetime.fromisoformat(existing["updated_at"]) >= cutoff:
            # Aggregate into existing alert
            for evt_id in detection.related_event_ids:
                if evt_id not in existing["related_event_ids"]:
                    existing["related_event_ids"].append(evt_id)

            existing["updated_at"] = now.isoformat()
            existing["risk_score"] = max(existing["risk_score"], score_breakdown.total_score)
            existing["event_count"] = len(existing["related_event_ids"])

            # If severity increased, upgrade
            sev_rank = {"low": 1, "medium": 2, "high": 3, "critical": 4}
            if sev_rank.get(score_breakdown.severity_level.lower(), 1) > sev_rank.get(existing["severity"], 1):
                existing["severity"] = score_breakdown.severity_level.lower()

            # Update DB record if exists
            if db:
                alert_record = db.query(SecurityAlert).filter(SecurityAlert.alert_id == existing["alert_id"]).first()
                if alert_record:
                    alert_record.related_event_ids = existing["related_event_ids"]
                    alert_record.risk_score = existing["risk_score"]
                    alert_record.severity = existing["severity"]
                    alert_record.updated_at = now
                    try:
                        db.commit()
                    except Exception as exc:
                        db.rollback()
                        logger.error("Failed to update grouped alert in DB: %s", exc)

            return existing

        # 2. Create new alert
        alert_id = f"alt-{uuid.uuid4().hex[:12]}"
        actions = list(self.RECOMMENDED_ACTIONS.get(category, ["Review audit logs and isolate source IP."]))
        attacker_id = f"atk-{tenant_id}-{source_ip.replace('.', '-').replace(':', '-')}"

        sev_rank = {"low": 1, "medium": 2, "high": 3, "critical": 4}
        rule_sev = (detection.severity or "low").lower()
        calc_sev = (score_breakdown.severity_level or "low").lower()
        final_sev = rule_sev if sev_rank.get(rule_sev, 1) >= sev_rank.get(calc_sev, 1) else calc_sev
        final_score = max(score_breakdown.total_score, 70.0 if final_sev == "high" else (90.0 if final_sev == "critical" else score_breakdown.total_score))

        alert_data = {
            "alert_id": alert_id,
            "tenant_id": tenant_id,
            "title": detection.title,
            "threat_category": category,
            "severity": final_sev,
            "risk_score": final_score,
            "confidence": detection.confidence,
            "description": detection.description,
            "summary": f"{final_sev.upper()} threat detected on {detection.asset_id} from {source_ip}",
            "source_ip": source_ip,
            "asset_id": detection.asset_id,
            "session_id": detection.session_id,
            "attacker_id": attacker_id,
            "related_event_ids": list(detection.related_event_ids),
            "mitre_techniques": techniques_data,
            "evidence": detection.evidence,
            "recommended_actions": actions,
            "status": "new",
            "created_at": now.isoformat(),
            "updated_at": now.isoformat(),
            "event_count": len(detection.related_event_ids),
        }

        self._active_alerts[key] = alert_data

        # 3. Persist to DB if session provided
        if db:
            try:
                alert_model = SecurityAlert(
                    alert_id=alert_id,
                    tenant_id=tenant_id,
                    title=alert_data["title"],
                    threat_category=category,
                    severity=alert_data["severity"],
                    risk_score=alert_data["risk_score"],
                    confidence=alert_data["confidence"],
                    description=alert_data["description"],
                    summary=alert_data["summary"],
                    source_ip=source_ip,
                    asset_id=detection.asset_id,
                    session_id=detection.session_id,
                    attacker_id=attacker_id,
                    related_event_ids=alert_data["related_event_ids"],
                    mitre_techniques=alert_data["mitre_techniques"],
                    evidence=alert_data["evidence"],
                    recommended_actions=alert_data["recommended_actions"],
                    status="new",
                    created_at=now,
                    updated_at=now,
                )
                db.add(alert_model)
                db.commit()
            except Exception as db_exc:
                db.rollback()
                logger.error("Failed to commit SecurityAlert to database: %s", db_exc)

        # 4. Broadcast via WebSocket
        ws_manager.broadcast_sync({
            "type": "NEW_ALERT",
            "data": alert_data,
        })

        return alert_data

    def get_tenant_alerts(self, tenant_id: str) -> List[Dict[str, Any]]:
        clean_tenant = tenant_id.strip()
        return [
            a for a in self._active_alerts.values()
            if a["tenant_id"] == clean_tenant
        ]
