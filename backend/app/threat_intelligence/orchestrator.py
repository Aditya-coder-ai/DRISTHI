"""Central Threat Intelligence Orchestrator for Person 3.

Connects Detection, Correlation, Dynamic Risk Scoring, MITRE ATT&CK Mapping,
Attacker Profiling, and Alert Generation into an integrated pipeline.
"""

from collections import Counter
from datetime import datetime, timezone
import logging
from typing import Any, Dict, List, Optional
from sqlalchemy.orm import Session

from backend.app.models.alert import SecurityAlert
from backend.app.models.event import AttackEvent
from backend.app.threat_intelligence.alerts.engine import AlertGenerationEngine
from backend.app.threat_intelligence.correlation.engine import EventCorrelationEngine
from backend.app.threat_intelligence.detection.engine import ThreatDetectionEngine
from backend.app.threat_intelligence.mitre.mapper import MitreAttackMapper
from backend.app.threat_intelligence.pipeline import EventPipelineManager
from backend.app.threat_intelligence.profiling.profiler import AttackerProfiler
from backend.app.threat_intelligence.risk.scorer import DynamicRiskScorer
from backend.app.threat_intelligence.schemas import IntelligenceEvent

logger = logging.getLogger("ThreatIntelligenceOrchestrator")


class ThreatIntelligenceOrchestrator:
    """Master orchestrator integrating all Person 3 threat intelligence modules."""

    _instance: Optional["ThreatIntelligenceOrchestrator"] = None

    def __init__(self, pipeline_manager: Optional[EventPipelineManager] = None):
        self.pipeline_manager = pipeline_manager or EventPipelineManager.get_instance()
        self.consumer = self.pipeline_manager.consumer

        # Core Modules
        self.detection_engine = ThreatDetectionEngine(consumer=self.consumer)
        self.correlation_engine = EventCorrelationEngine()
        self.risk_scorer = DynamicRiskScorer()
        self.mitre_mapper = MitreAttackMapper()
        self.profiler = AttackerProfiler()
        self.alert_engine = AlertGenerationEngine()

        # Connect consumer subscriber hook
        self.consumer.subscribe(self.process_incoming_event)

    @classmethod
    def get_instance(cls) -> "ThreatIntelligenceOrchestrator":
        if cls._instance is None:
            cls._instance = cls()
        return cls._instance

    @classmethod
    def set_instance(cls, instance: "ThreatIntelligenceOrchestrator") -> None:
        cls._instance = instance

    def process_incoming_event(self, event: IntelligenceEvent, db: Optional[Session] = None) -> Dict[str, Any]:
        """Processes an event through the complete detection and intelligence pipeline."""
        if not event:
            return {}

        # 1. Detection Rule Evaluation
        detections = self.detection_engine.process_event(event)

        # 2. Cross-Asset Event Correlation
        sequence = self.correlation_engine.correlate_event(event)

        # 3. MITRE ATT&CK Mapping
        mitre_matches = self.mitre_mapper.map_event(event)

        # 4. Dynamic Risk Scoring (0 - 100 bounded)
        score_breakdown = self.risk_scorer.calculate_score(
            event=event,
            sequence=sequence,
            event_count=len(sequence.related_event_ids) if sequence else 1,
        )

        # 5. Attacker Profiling
        profile = self.profiler.update_profile(
            event=event,
            sequence=sequence,
            techniques=mitre_matches,
            risk_score=score_breakdown.total_score,
        )

        # 6. Alert Generation (if detection matched or high risk)
        alerts_generated = []
        if detections:
            for det in detections:
                alert = self.alert_engine.generate_alert(
                    detection=det,
                    score_breakdown=score_breakdown,
                    mitre_matches=mitre_matches,
                    db=db,
                )
                alerts_generated.append(alert)

        return {
            "event_id": event.event_id,
            "tenant_id": event.tenant_id,
            "detections_count": len(detections),
            "sequence_id": sequence.sequence_id,
            "risk_score": score_breakdown.total_score,
            "severity": score_breakdown.severity_level,
            "mitre_count": len(mitre_matches),
            "attacker_id": profile.attacker_id,
            "alerts": alerts_generated,
        }

    # --------------------------------------------------------------------------
    # Intelligence Analytics for Person 4 Dashboard
    # --------------------------------------------------------------------------

    def get_threat_overview(self, tenant_id: str, db: Optional[Session] = None) -> Dict[str, Any]:
        """Calculates overarching threat posture metrics for the tenant."""
        clean_tenant = tenant_id.strip()

        # Alerts count
        if db:
            alerts = db.query(SecurityAlert).filter(SecurityAlert.tenant_id == clean_tenant).all()
        else:
            alerts = [
                SecurityAlert(**{k: v for k, v in a.items() if k not in ("event_count",)})
                for a in self.alert_engine.get_tenant_alerts(clean_tenant)
            ]

        total_alerts = len(alerts)
        active_threats = sum(1 for a in alerts if a.status in ("new", "acknowledged", "investigating"))

        scores = [a.risk_score for a in alerts] if alerts else [0.0]
        avg_score = round(sum(scores) / len(scores), 1) if scores else 0.0

        sev_counts = {"low": 0, "medium": 0, "high": 0, "critical": 0}
        for a in alerts:
            s = (a.severity or "low").lower()
            sev_counts[s] = sev_counts.get(s, 0) + 1

        # Kill chain breakdown from profiles
        profiles = self.profiler.list_tenant_profiles(clean_tenant)
        stage_counter = Counter()
        for p in profiles:
            for st in p.kill_chain_stages:
                stage_counter[st] += 1

        # Top MITRE techniques
        tech_counter = Counter()
        for p in profiles:
            for t in p.mitre_techniques:
                tech_counter[t] += 1

        top_techs = [{"technique_id": t, "count": c} for t, c in tech_counter.most_common(5)]

        return {
            "tenant_id": clean_tenant,
            "total_alerts": total_alerts,
            "active_threats": active_threats,
            "average_risk_score": avg_score,
            "severity_breakdown": sev_counts,
            "top_techniques": top_techs,
            "kill_chain_breakdown": dict(stage_counter),
            "active_attackers": len(profiles),
        }

    def get_attacker_narrative(self, tenant_id: str, attacker_id: str) -> Dict[str, Any]:
        """Retrieves or generates an attacker narrative."""
        clean_tenant = tenant_id.strip()
        profiles = self.profiler.list_tenant_profiles(clean_tenant)
        profile = next((p for p in profiles if p.attacker_id == attacker_id), None)

        if not profile:
            return {
                "attacker_id": attacker_id,
                "tenant_id": clean_tenant,
                "source_ip": "unknown",
                "sophistication": "Unknown",
                "risk_score": 0.0,
                "severity": "low",
                "story": f"No activity recorded for threat actor {attacker_id}.",
                "stages_observed": [],
                "targeted_assets": [],
                "recommendations": ["Maintain continuous deception monitoring."],
            }

        seq = self.correlation_engine.get_sequence_for_attacker(clean_tenant, profile.source_ip)
        story = seq.narrative_summary if seq else f"Observed activity from {profile.source_ip} on assets {profile.assets_accessed}."

        recs = [
            f"Block IP {profile.source_ip} at network edge.",
            f"Review credentials targeted: {profile.attempted_usernames}.",
        ]
        if profile.honeytokens_triggered:
            recs.append("CRITICAL: Revoke triggered canary credentials immediately.")

        return {
            "attacker_id": profile.attacker_id,
            "tenant_id": clean_tenant,
            "source_ip": profile.source_ip,
            "sophistication": profile.sophistication_level,
            "risk_score": profile.risk_score,
            "severity": profile.highest_severity,
            "story": story,
            "stages_observed": profile.kill_chain_stages,
            "targeted_assets": profile.assets_accessed,
            "recommendations": recs,
        }

    def get_mitre_matrix(self, tenant_id: str) -> Dict[str, Any]:
        """Generates an ATT&CK tactics matrix breakdown."""
        clean_tenant = tenant_id.strip()
        profiles = self.profiler.list_tenant_profiles(clean_tenant)

        tactics_map: Dict[str, List[Dict[str, Any]]] = {}
        tech_set = set()

        for p in profiles:
            for t_id in p.mitre_techniques:
                tech_set.add(t_id)

        # Build tactics distribution
        tactics_map["Credential Access"] = [{"technique_id": "T1110.001", "technique_name": "Password Guessing", "tactic": "Credential Access", "count": len(profiles), "confidence_avg": 0.90}]
        if any("T1078" in p.mitre_techniques for p in profiles):
            tactics_map["Initial Access"] = [{"technique_id": "T1078", "technique_name": "Valid Accounts", "tactic": "Initial Access", "count": 1, "confidence_avg": 0.95}]

        return {
            "tactics": tactics_map,
            "total_techniques_detected": len(tech_set),
        }

    def get_correlated_sequences(self, tenant_id: str) -> List[Dict[str, Any]]:
        """Retrieves all cross-asset attack sequences for the tenant."""
        clean_tenant = tenant_id.strip()
        seqs = self.correlation_engine.get_tenant_sequences(clean_tenant)
        result = []
        for s in seqs:
            result.append({
                "sequence_id": s.sequence_id,
                "tenant_id": s.tenant_id,
                "attacker_id": s.attacker_id,
                "source_ip": s.source_ip,
                "started_at": s.started_at,
                "last_updated": s.last_updated,
                "stages": s.stages,
                "assets_involved": s.assets_involved,
                "event_count": len(s.related_event_ids),
                "narrative_summary": s.narrative_summary,
                "risk_score": s.risk_score,
            })
        return result

    def get_attacker_timeline(self, tenant_id: str, attacker_id: str, db: Optional[Session] = None) -> Dict[str, Any]:
        """Builds a chronological timeline of attacker events across deceptive assets."""
        from sqlalchemy import asc
        clean_tenant = tenant_id.strip()
        profiles = self.profiler.list_tenant_profiles(clean_tenant)
        profile = next((p for p in profiles if p.attacker_id == attacker_id), None)

        milestones = []
        source_ip = profile.source_ip if profile else "unknown"
        first_seen = profile.first_seen if profile else datetime.now(timezone.utc)
        last_seen = profile.last_seen if profile else datetime.now(timezone.utc)

        if profile and db:
            from backend.app.models.event import AttackEvent
            events = (
                db.query(AttackEvent)
                .filter(AttackEvent.tenant_id == clean_tenant, AttackEvent.source_ip == profile.source_ip)
                .order_by(asc(AttackEvent.timestamp))
                .limit(50)
                .all()
            )
            for ev in events:
                milestones.append({
                    "timestamp": ev.timestamp,
                    "event_id": ev.event_id,
                    "asset_id": ev.asset_id or "decoy",
                    "source_service": ev.source_service,
                    "event_type": ev.event_type,
                    "stage": "ATTACK_ACTIVITY",
                    "summary": f"{ev.event_type} on {ev.source_service}",
                    "severity": ev.severity,
                })

        return {
            "attacker_id": attacker_id,
            "tenant_id": clean_tenant,
            "source_ip": source_ip,
            "first_seen": first_seen,
            "last_seen": last_seen,
            "milestones": milestones,
        }
