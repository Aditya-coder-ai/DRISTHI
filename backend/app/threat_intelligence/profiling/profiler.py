"""Attacker Profiling and Sophistication Analysis Engine for Person 3."""

from datetime import datetime
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field

from backend.app.threat_intelligence.correlation.engine import CorrelatedAttackSequence
from backend.app.threat_intelligence.mitre.mapper import MitreTechniqueMatch
from backend.app.threat_intelligence.schemas import IntelligenceEvent


class ComprehensiveAttackerProfile(BaseModel):
    """Enriched behavioral profile of an observed threat actor."""
    attacker_id: str
    tenant_id: str
    source_ip: str
    first_seen: datetime
    last_seen: datetime
    total_events: int = 0
    total_sessions: int = 0
    highest_severity: str = "low"
    risk_score: float = 0.0
    sophistication_level: str = "Opportunistic Scanner"
    risk_trajectory: str = "stable"  # escalating, stable, declining
    services_targeted: List[str] = Field(default_factory=list)
    assets_accessed: List[str] = Field(default_factory=list)
    attempted_usernames: List[str] = Field(default_factory=list)
    attempted_commands: List[str] = Field(default_factory=list)
    mitre_techniques: List[str] = Field(default_factory=list)
    tactics_observed: List[str] = Field(default_factory=list)
    honeytokens_triggered: List[str] = Field(default_factory=list)
    kill_chain_stages: List[str] = Field(default_factory=list)


class AttackerProfiler:
    """Maintains enriched, tenant-isolated behavioral threat actor profiles."""

    def __init__(self):
        # Profiles keyed by (tenant_id, source_ip)
        self._profiles: Dict[str, ComprehensiveAttackerProfile] = {}

    @classmethod
    def evaluate_sophistication(
        cls,
        total_events: int,
        services_count: int,
        has_lateral: bool,
        has_exfil: bool,
        has_exec: bool,
    ) -> str:
        """Determines threat actor sophistication based on observed kill chain behavior."""
        if has_lateral and (has_exfil or has_exec):
            return "Advanced Persistent Threat (APT)"
        if has_exfil or has_exec or services_count >= 3:
            return "Targeted Intruder"
        if services_count >= 2 or total_events >= 5:
            return "Opportunistic Scanner"
        return "Script Kiddie"

    def update_profile(
        self,
        event: IntelligenceEvent,
        sequence: Optional[CorrelatedAttackSequence] = None,
        techniques: Optional[List[MitreTechniqueMatch]] = None,
        risk_score: float = 0.0,
    ) -> ComprehensiveAttackerProfile:
        """Updates or constructs the comprehensive profile for an attacker IP within a tenant."""
        key = f"{event.tenant_id}:{event.source_ip}"
        now = event.timestamp

        profile = self._profiles.get(key)
        if not profile:
            profile = ComprehensiveAttackerProfile(
                attacker_id=f"atk-{event.tenant_id}-{event.source_ip.replace('.', '-').replace(':', '-')}",
                tenant_id=event.tenant_id,
                source_ip=event.source_ip,
                first_seen=now,
                last_seen=now,
            )
            self._profiles[key] = profile

        # Update timestamps
        if now < profile.first_seen:
            profile.first_seen = now
        if now > profile.last_seen:
            profile.last_seen = now

        profile.total_events += 1

        # Track accessed surfaces
        if event.source_service not in profile.services_targeted:
            profile.services_targeted.append(event.source_service)

        if event.asset_id not in profile.assets_accessed:
            profile.assets_accessed.append(event.asset_id)

        if event.username and event.username not in profile.attempted_usernames:
            profile.attempted_usernames.append(event.username)

        cmd = event.activity.get("command") or event.metadata.get("command")
        if cmd and cmd not in profile.attempted_commands:
            profile.attempted_commands.append(cmd)

        if event.honeytoken_id and event.honeytoken_id not in profile.honeytokens_triggered:
            profile.honeytokens_triggered.append(event.honeytoken_id)

        # MITRE attribution
        if techniques:
            for t in techniques:
                if t.technique_id not in profile.mitre_techniques:
                    profile.mitre_techniques.append(t.technique_id)
                if t.tactic not in profile.tactics_observed:
                    profile.tactics_observed.append(t.tactic)

        # Trajectory & Severity
        sev_rank = {"low": 1, "medium": 2, "high": 3, "critical": 4}
        if sev_rank.get(event.severity, 1) > sev_rank.get(profile.highest_severity, 1):
            profile.highest_severity = event.severity

        # Update Risk Score
        prev_risk = profile.risk_score
        profile.risk_score = max(profile.risk_score, risk_score)
        if profile.risk_score > prev_risk + 5.0:
            profile.risk_trajectory = "escalating"
        elif profile.risk_score < prev_risk:
            profile.risk_trajectory = "declining"
        else:
            profile.risk_trajectory = "stable"

        # Update stages & sophistication
        if sequence:
            profile.kill_chain_stages = list(sequence.stages)

        has_lateral = "LATERAL_MOVEMENT" in profile.kill_chain_stages or bool(profile.honeytokens_triggered)
        has_exfil = "EXFILTRATION" in profile.kill_chain_stages
        has_exec = "EXECUTION" in profile.kill_chain_stages

        profile.sophistication_level = self.evaluate_sophistication(
            total_events=profile.total_events,
            services_count=len(profile.services_targeted),
            has_lateral=has_lateral,
            has_exfil=has_exfil,
            has_exec=has_exec,
        )

        return profile

    def get_profile(self, tenant_id: str, attacker_ip: str) -> Optional[ComprehensiveAttackerProfile]:
        key = f"{tenant_id.strip()}:{attacker_ip.strip()}"
        return self._profiles.get(key)

    def list_tenant_profiles(self, tenant_id: str) -> List[ComprehensiveAttackerProfile]:
        clean_tenant = tenant_id.strip()
        return [p for p in self._profiles.values() if p.tenant_id == clean_tenant]
