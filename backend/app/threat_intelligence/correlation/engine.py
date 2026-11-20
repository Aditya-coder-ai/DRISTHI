"""Cross-Asset Event Correlation Engine for Person 3."""

from datetime import datetime, timezone, timedelta
from typing import Any, Dict, List, Optional
import uuid
from pydantic import BaseModel, Field

from backend.app.threat_intelligence.schemas import IntelligenceEvent, ThreatEventCategory


class CorrelatedAttackSequence(BaseModel):
    """Represents a multi-stage attack journey correlated across multiple deceptive assets."""
    sequence_id: str = Field(default_factory=lambda: f"seq-{uuid.uuid4().hex[:12]}")
    tenant_id: str
    source_ip: str
    attacker_id: Optional[str] = None
    started_at: datetime
    last_updated: datetime
    assets_involved: List[str] = Field(default_factory=list)
    services_involved: List[str] = Field(default_factory=list)
    stages: List[str] = Field(default_factory=list)
    related_event_ids: List[str] = Field(default_factory=list)
    usernames_attempted: List[str] = Field(default_factory=list)
    honeytokens_hit: List[str] = Field(default_factory=list)
    narrative_summary: str = ""
    risk_score: float = 0.0


class EventCorrelationEngine:
    """Correlates security events across assets, sessions, and credentials into unified attack narratives."""

    STAGE_ORDER = [
        "RECONNAISSANCE",
        "INITIAL_ACCESS",
        "EXECUTION",
        "DISCOVERY",
        "CREDENTIAL_ACCESS",
        "LATERAL_MOVEMENT",
        "EXFILTRATION",
    ]

    def __init__(self, correlation_window_minutes: int = 60):
        self.correlation_window_minutes = correlation_window_minutes
        # Sequences keyed by (tenant_id, source_ip)
        self._sequences: Dict[str, CorrelatedAttackSequence] = {}

    def _determine_stage(self, event: IntelligenceEvent) -> str:
        """Maps an event to a cyber kill chain progression stage."""
        evt_type = event.event_type.lower()
        cat = event.event_category

        if evt_type in ("credential_reuse",) or event.trigger_type == "credential_reuse":
            return "LATERAL_MOVEMENT"
        if evt_type in ("canary_triggered", "bait_credential_trigger", "honeytoken_trigger") or cat == ThreatEventCategory.HONEYTOKEN_ACTIVATION:
            return "CREDENTIAL_ACCESS"
        if evt_type in ("file_download",) or (cat == ThreatEventCategory.FILE_TRANSFER and event.status == "success"):
            return "EXFILTRATION"
        if evt_type in ("database_enumeration",) or any(sc in str(event.activity.get("command") or "").lower() for sc in ("whoami", "id", "uname")):
            return "DISCOVERY"
        if cat == ThreatEventCategory.COMMAND_EXECUTION or evt_type in ("command_execution", "query_execution"):
            return "EXECUTION"
        if cat == ThreatEventCategory.AUTHENTICATION or evt_type in ("login_attempt", "login_failed", "login_success"):
            return "INITIAL_ACCESS"
        if cat == ThreatEventCategory.RECONNAISSANCE_PROBE or evt_type in ("suspicious_request", "port_scan"):
            return "RECONNAISSANCE"

        return "RECONNAISSANCE"

    def correlate_event(self, event: IntelligenceEvent) -> CorrelatedAttackSequence:
        """Ingests an event and links it into an ongoing or new multi-stage attack sequence."""
        key = f"{event.tenant_id}:{event.source_ip}"
        now = event.timestamp
        cutoff = now - timedelta(minutes=self.correlation_window_minutes)

        seq = self._sequences.get(key)
        if not seq or seq.last_updated < cutoff:
            # Initialize new attack sequence
            seq = CorrelatedAttackSequence(
                tenant_id=event.tenant_id,
                source_ip=event.source_ip,
                attacker_id=f"atk-{event.tenant_id}-{event.source_ip.replace('.', '-').replace(':', '-')}",
                started_at=now,
                last_updated=now,
            )
            self._sequences[key] = seq

        # Update sequence
        seq.last_updated = now
        if event.event_id not in seq.related_event_ids:
            seq.related_event_ids.append(event.event_id)

        if event.asset_id not in seq.assets_involved:
            seq.assets_involved.append(event.asset_id)

        if event.source_service not in seq.services_involved:
            seq.services_involved.append(event.source_service)

        if event.username and event.username not in seq.usernames_attempted:
            seq.usernames_attempted.append(event.username)

        if event.honeytoken_id and event.honeytoken_id not in seq.honeytokens_hit:
            seq.honeytokens_hit.append(event.honeytoken_id)

        stage = self._determine_stage(event)
        if stage not in seq.stages:
            seq.stages.append(stage)

        # Sort stages according to kill-chain progression
        seq.stages.sort(key=lambda s: self.STAGE_ORDER.index(s) if s in self.STAGE_ORDER else 99)

        # Generate synthesized narrative
        seq.narrative_summary = self.generate_narrative(seq)
        return seq

    def generate_narrative(self, sequence: CorrelatedAttackSequence) -> str:
        """Synthesizes a human-readable attack narrative from sequence telemetry."""
        services_str = ", ".join(s.upper() for s in sequence.services_involved) or "unknown services"
        assets_str = ", ".join(sequence.assets_involved) or "unknown decoys"
        stages_str = " -> ".join(sequence.stages)

        narrative = (
            f"Adversary from IP {sequence.source_ip} initiated activity targeting {services_str} "
            f"across decoy assets [{assets_str}]. Observed attack progression: {stages_str}. "
            f"Total interactions recorded: {len(sequence.related_event_ids)}."
        )

        if sequence.honeytokens_hit:
            tokens_str = ", ".join(sequence.honeytokens_hit)
            narrative += f" CRITICAL: Adversary interacted with planted canary honeytokens: [{tokens_str}]."

        if "LATERAL_MOVEMENT" in sequence.stages:
            narrative += " Lateral movement detected: credentials harvested on one asset were reused on another service."

        return narrative

    def get_tenant_sequences(self, tenant_id: str) -> List[CorrelatedAttackSequence]:
        clean_tenant = tenant_id.strip()
        return [
            seq for seq in self._sequences.values()
            if seq.tenant_id == clean_tenant
        ]

    def get_sequence_for_attacker(self, tenant_id: str, attacker_ip: str) -> Optional[CorrelatedAttackSequence]:
        key = f"{tenant_id.strip()}:{attacker_ip.strip()}"
        return self._sequences.get(key)
