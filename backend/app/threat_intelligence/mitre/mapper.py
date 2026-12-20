"""Deep MITRE ATT&CK Enterprise Matrix Mapping Engine for Person 3."""

from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field

from backend.app.threat_intelligence.schemas import IntelligenceEvent, ThreatEventCategory


class MitreTechniqueMatch(BaseModel):
    """Evidence-backed MITRE ATT&CK technique mapping."""
    technique_id: str
    technique_name: str
    tactic: str
    confidence: float  # 0.0 to 1.0
    evidence: str


class MitreAttackMapper:
    """Classifies events against official MITRE ATT&CK Enterprise tactics and techniques."""

    @classmethod
    def map_event(cls, event: IntelligenceEvent) -> List[MitreTechniqueMatch]:
        """Evaluates an IntelligenceEvent and attaches evidence-backed ATT&CK techniques."""
        matches: List[MitreTechniqueMatch] = []
        evt_type = event.event_type.lower()
        service = event.source_service.lower()
        activity = event.activity or {}
        metadata = event.metadata or {}
        command = str(activity.get("command") or metadata.get("command") or "").lower()
        query = str(activity.get("query") or metadata.get("query") or "").lower()
        path = str(activity.get("path") or metadata.get("path") or "").lower()

        # 1. T1110.001 - Password Guessing
        if (event.status == "failed" or "fail" in evt_type) and event.event_category == ThreatEventCategory.AUTHENTICATION:
            matches.append(
                MitreTechniqueMatch(
                    technique_id="T1110.001",
                    technique_name="Brute Force: Password Guessing",
                    tactic="Credential Access",
                    confidence=0.90,
                    evidence=f"Authentication failure on {service.upper()} from {event.source_ip} (user: '{event.username or 'unknown'}')",
                )
            )

        # 2. T1078 - Valid Accounts (Bait credential trigger or successful honeypot login)
        if (
            evt_type in ("canary_triggered", "bait_credential_trigger", "login_success")
            or event.trigger_type in ("credential_use", "canary_hit")
            or metadata.get("bait_credential_triggered")
        ):
            matches.append(
                MitreTechniqueMatch(
                    technique_id="T1078",
                    technique_name="Valid Accounts",
                    tactic="Initial Access / Defense Evasion",
                    confidence=0.95,
                    evidence=f"Adversary authenticated using bait identity '{event.username}' on decoy asset {event.asset_id}",
                )
            )

        # 3. T1059.004 - Command and Scripting Interpreter: Unix Shell
        if event.event_category == ThreatEventCategory.COMMAND_EXECUTION or evt_type == "command_execution" or command:
            matches.append(
                MitreTechniqueMatch(
                    technique_id="T1059.004",
                    technique_name="Command and Scripting Interpreter: Unix Shell",
                    tactic="Execution",
                    confidence=0.95,
                    evidence=f"Executed command '{command}' in simulated Linux shell from {event.source_ip}",
                )
            )

        # 4. T1082 - System Information Discovery
        if any(sc in command for sc in ("uname", "hostname", "whoami", "id", "cat /etc/issue")):
            matches.append(
                MitreTechniqueMatch(
                    technique_id="T1082",
                    technique_name="System Information Discovery",
                    tactic="Discovery",
                    confidence=0.90,
                    evidence=f"Attacker probed host system information: '{command}'",
                )
            )

        # 5. T1083 - File and Directory Discovery
        if (
            evt_type in ("file_access", "database_enumeration")
            or any(dc in command for dc in ("ls", "dir", "find", "cat /etc/passwd"))
            or any(de in query for de in ("show tables", "show databases", "information_schema"))
        ):
            matches.append(
                MitreTechniqueMatch(
                    technique_id="T1083",
                    technique_name="File and Directory Discovery",
                    tactic="Discovery",
                    confidence=0.88,
                    evidence=f"Directory/schema exploration action={evt_type}, target={command or query or path or '/'}",
                )
            )

        # 6. T1048 - Exfiltration Over Alternative Protocol
        if evt_type in ("file_download",) or (event.event_category == ThreatEventCategory.FILE_TRANSFER and event.status == "success"):
            target_file = activity.get("filename") or activity.get("path") or "decoy_file"
            matches.append(
                MitreTechniqueMatch(
                    technique_id="T1048",
                    technique_name="Exfiltration Over Alternative Protocol",
                    tactic="Exfiltration",
                    confidence=0.90,
                    evidence=f"Attacker exfiltrated decoy asset '{target_file}' via {service.upper()}",
                )
            )

        # 7. T1190 - Exploit Public-Facing Application (SQLi / path traversal)
        if any(sq in query or sq in path for sq in ("union select", "' or '1'='1", "drop table", "../", "..\\")):
            matches.append(
                MitreTechniqueMatch(
                    technique_id="T1190",
                    technique_name="Exploit Public-Facing Application",
                    tactic="Initial Access",
                    confidence=0.88,
                    evidence=f"Observed injection or traversal exploit signature in request targeting {event.asset_id}",
                )
            )

        # 8. T1046 - Network Service Discovery (Web Probes)
        if evt_type in ("suspicious_request", "port_scan") or event.event_category == ThreatEventCategory.RECONNAISSANCE_PROBE:
            matches.append(
                MitreTechniqueMatch(
                    technique_id="T1046",
                    technique_name="Network Service Discovery",
                    tactic="Discovery",
                    confidence=0.85,
                    evidence=f"Scanner reconnaissance probe targeting '{path or activity.get('url', '/')}'",
                )
            )

        # 9. T1552.001 - Unsecured Credentials: Credentials in Files
        if "/etc/shadow" in command or "credentials" in path or "password" in command:
            matches.append(
                MitreTechniqueMatch(
                    technique_id="T1552.001",
                    technique_name="Unsecured Credentials: Credentials in Files",
                    tactic="Credential Access",
                    confidence=0.92,
                    evidence=f"Attacker attempted access to sensitive credential store: {command or path}",
                )
            )

        return matches
