"""Cross-Service Breadcrumb Graph Management and Lateral Movement Correlation Services."""

from datetime import datetime, timedelta, timezone
from pathlib import PurePosixPath
from typing import Any, Dict, List, Optional, Tuple
import uuid

from sqlalchemy import desc
from sqlalchemy.orm import Session

from backend.app.core.config import settings
from backend.app.core.exceptions import (
    CrossTenantAccessDeniedException,
    InvalidPayloadException,
    ResourceNotFoundException,
)
from backend.app.core.logging import logger
from backend.app.models.asset import DeceptiveAsset
from backend.app.models.attacker import AttackerProfile
from backend.app.models.breadcrumb import BreadcrumbLink, LateralMovementIncident
from backend.app.models.event import AttackEvent
from backend.app.models.honeytoken import Honeytoken
from backend.app.models.mitre import MitreMapping
from backend.app.models.session import AttackerSession
from backend.app.schemas.breadcrumb import (
    BreadcrumbArtifact,
    BreadcrumbCreate,
    BreadcrumbStatus,
    CorrelationMatchType,
    sanitize_breadcrumb_metadata,
)
from backend.app.schemas.event import SeverityLevel
from backend.app.schemas.honeytoken import HoneytokenStatus
from backend.app.services.attacker_service import SEVERITY_WEIGHTS
from backend.app.services.breadcrumb_artifact_generator import generate_breadcrumb_artifact
from backend.app.utils.timestamps import ensure_utc

_CANDIDATE_EVENT_SCAN_LIMIT = 200
_PATH_KEYS = ("path", "filename", "url", "command", "input", "file_path", "placement_path", "target_file")
_SEVERITY_ORDER = ["low", "medium", "high", "critical"]


class BreadcrumbConflictError(Exception):
    """Raised when an identical breadcrumb link already exists in the tenant."""


class BreadcrumbService:
    """Manages tenant-scoped creation, graph queries, and revocation of breadcrumb links."""

    def __init__(self, db: Session, tenant_id: str):
        self.db = db
        self.tenant_id = tenant_id.strip()

    def _require_tenant_asset(self, asset_id: str, role: str) -> DeceptiveAsset:
        clean_id = asset_id.strip()
        asset = self.db.query(DeceptiveAsset).filter(DeceptiveAsset.asset_id == clean_id).first()
        if not asset:
            raise ResourceNotFoundException(f"{role} asset '{clean_id}' not found in asset registry")
        if asset.tenant_id != self.tenant_id:
            raise CrossTenantAccessDeniedException(
                f"Access denied: {role} asset '{clean_id}' belongs to another tenant"
            )
        return asset

    def _require_tenant_honeytoken(self, token_id: str) -> Honeytoken:
        clean_id = token_id.strip()
        token = self.db.query(Honeytoken).filter(Honeytoken.token_id == clean_id).first()
        if not token:
            raise ResourceNotFoundException(f"Honeytoken '{clean_id}' not found")
        if token.tenant_id != self.tenant_id:
            raise CrossTenantAccessDeniedException(
                f"Access denied: honeytoken '{clean_id}' belongs to another tenant"
            )
        # Dynamic expiration check
        if token.status == HoneytokenStatus.ACTIVE.value and token.expires_at:
            now = datetime.now(timezone.utc)
            if ensure_utc(token.expires_at) <= now:
                token.status = HoneytokenStatus.EXPIRED.value
                token.updated_at = now
                self.db.flush()
        return token

    def get_breadcrumb(self, link_id: str) -> Optional[BreadcrumbLink]:
        clean_id = link_id.strip()
        link = self.db.query(BreadcrumbLink).filter(BreadcrumbLink.id == clean_id).first()
        if not link:
            return None
        if link.tenant_id != self.tenant_id:
            raise CrossTenantAccessDeniedException(
                f"Access denied: breadcrumb link '{clean_id}' belongs to another tenant"
            )
        return link

    def create_breadcrumb(
        self,
        payload: BreadcrumbCreate,
        *,
        commit: bool = True,
    ) -> Tuple[BreadcrumbLink, Honeytoken, BreadcrumbArtifact]:
        """Creates a tenant-isolated breadcrumb link and returns the provisioning artifact."""
        if payload.tenant_id and payload.tenant_id.strip() != self.tenant_id:
            raise CrossTenantAccessDeniedException(
                f"Unauthorized: cannot create breadcrumb link under foreign tenant '{payload.tenant_id}'"
            )

        if payload.source_asset_id == payload.target_asset_id:
            raise InvalidPayloadException("source_asset_id and target_asset_id must be distinct assets")

        source_asset = self._require_tenant_asset(payload.source_asset_id, role="source")
        target_asset = self._require_tenant_asset(payload.target_asset_id, role="target")

        raw_creds: Optional[Dict[str, Any]] = None
        new_token_pending = False
        now = datetime.now(timezone.utc)

        if payload.honeytoken_id:
            honeytoken = self._require_tenant_honeytoken(payload.honeytoken_id)
            if honeytoken.status in (HoneytokenStatus.REVOKED.value, HoneytokenStatus.EXPIRED.value):
                raise InvalidPayloadException(
                    f"Cannot create active breadcrumb link using {honeytoken.status} honeytoken '{honeytoken.token_id}'"
                )
        else:
            from backend.app.services.honeytoken_service import HoneytokenService

            spec = payload.generate_honeytoken
            if spec is None:
                raise InvalidPayloadException("Provide either 'honeytoken_id' or 'generate_honeytoken'")
            raw_creds, secret, masked = HoneytokenService.generate_credentials(spec.token_type, spec.name)
            token_hash = HoneytokenService.hash_token(secret)
            token_id = f"htk-{spec.token_type[:3]}-{uuid.uuid4().hex[:10]}"
            expires_at = now + timedelta(days=spec.expires_in_days) if spec.expires_in_days else None
            token_meta = sanitize_breadcrumb_metadata(
                {
                    **(spec.metadata or {}),
                    "planted_on_asset_id": source_asset.asset_id,
                    "placement_path": payload.placement_path,
                }
            )
            honeytoken = Honeytoken(
                token_id=token_id,
                tenant_id=self.tenant_id,
                asset_id=target_asset.asset_id,
                token_type=spec.token_type.strip().lower(),
                name=spec.name.strip(),
                description=spec.description.strip() if spec.description else None,
                token_value_masked=masked,
                token_hash=token_hash,
                status=HoneytokenStatus.ACTIVE.value,
                token_metadata=token_meta,
                trigger_count=0,
                expires_at=expires_at,
                created_at=now,
                updated_at=now,
            )
            new_token_pending = True

        # Check duplicate edge inside this tenant
        existing = self.db.query(BreadcrumbLink).filter(
            BreadcrumbLink.tenant_id == self.tenant_id,
            BreadcrumbLink.source_asset_id == source_asset.asset_id,
            BreadcrumbLink.target_asset_id == target_asset.asset_id,
            BreadcrumbLink.honeytoken_id == honeytoken.token_id,
            BreadcrumbLink.placement_path == payload.placement_path,
        ).first()
        if existing:
            raise BreadcrumbConflictError(
                f"Breadcrumb link already exists (id='{existing.id}') for the same assets, honeytoken, and placement_path"
            )

        artifact = generate_breadcrumb_artifact(
            source_asset=source_asset,
            target_asset=target_asset,
            honeytoken=honeytoken,
            placement_path=payload.placement_path,
            artifact_format=payload.artifact_format.value,
            raw_credentials=raw_creds,
            metadata=payload.metadata,
        )

        safe_metadata = sanitize_breadcrumb_metadata(payload.metadata or {})
        link = BreadcrumbLink(
            id=f"brd-{uuid.uuid4().hex[:12]}",
            tenant_id=self.tenant_id,
            source_asset_id=source_asset.asset_id,
            target_asset_id=target_asset.asset_id,
            honeytoken_id=honeytoken.token_id,
            placement_path=payload.placement_path,
            description=payload.description.strip() if payload.description else None,
            status=BreadcrumbStatus.ACTIVE.value,
            trigger_count=0,
            artifact_type=artifact.artifact_type,
            link_metadata=safe_metadata,
            created_at=now,
            updated_at=now,
        )

        if new_token_pending:
            self.db.add(honeytoken)
            self.db.flush()
        self.db.add(link)
        if commit:
            self.db.commit()
        else:
            self.db.flush()
        self.db.refresh(honeytoken)
        self.db.refresh(link)

        logger.info(
            "Created breadcrumb link %s (tenant=%s, source=%s, target=%s, honeytoken_id=%s, path=%s)",
            link.id,
            self.tenant_id,
            link.source_asset_id,
            link.target_asset_id,
            link.honeytoken_id,
            link.placement_path,
        )
        return link, honeytoken, artifact

    def get_graph(
        self,
        status_filter: Optional[str] = None,
        include_unlinked_assets: bool = True,
    ) -> Dict[str, Any]:
        """Builds a tenant-scoped node/edge graph payload ready for frontend visualization."""
        edge_query = self.db.query(BreadcrumbLink).filter(
            BreadcrumbLink.tenant_id == self.tenant_id
        )
        if status_filter:
            edge_query = edge_query.filter(BreadcrumbLink.status == status_filter.strip().lower())
        edges = edge_query.order_by(desc(BreadcrumbLink.created_at)).all()

        # Summary counts across all links in tenant
        all_links = self.db.query(BreadcrumbLink).filter(
            BreadcrumbLink.tenant_id == self.tenant_id
        ).all()
        active_edges = sum(1 for l in all_links if l.status == BreadcrumbStatus.ACTIVE.value)
        triggered_edges = sum(1 for l in all_links if l.status == BreadcrumbStatus.TRIGGERED.value)
        revoked_edges = sum(1 for l in all_links if l.status == BreadcrumbStatus.REVOKED.value)
        total_triggers = sum(l.trigger_count for l in all_links)

        incident_count = self.db.query(LateralMovementIncident).filter(
            LateralMovementIncident.tenant_id == self.tenant_id
        ).count()

        # Lookup honeytokens referenced by edges for masked display metadata
        token_ids = {e.honeytoken_id for e in edges}
        token_map: Dict[str, Honeytoken] = {}
        if token_ids:
            tokens = self.db.query(Honeytoken).filter(
                Honeytoken.tenant_id == self.tenant_id,
                Honeytoken.token_id.in_(token_ids),
            ).all()
            token_map = {t.token_id: t for t in tokens}

        # Lookup nodes (assets) strictly scoped to tenant
        assets_query = self.db.query(DeceptiveAsset).filter(
            DeceptiveAsset.tenant_id == self.tenant_id
        )
        if not include_unlinked_assets:
            referenced_asset_ids = {e.source_asset_id for e in edges} | {e.target_asset_id for e in edges}
            if referenced_asset_ids:
                assets_query = assets_query.filter(DeceptiveAsset.asset_id.in_(referenced_asset_ids))
            else:
                assets_query = assets_query.filter(DeceptiveAsset.asset_id == "__none__")
        assets = assets_query.order_by(DeceptiveAsset.asset_id).all()

        nodes_payload = []
        for asset in assets:
            cfg = asset.config_metadata or {}
            port_val = cfg.get("port") or cfg.get("port_pg") or cfg.get("port_my")
            try:
                port_int = int(port_val) if port_val is not None else None
            except (TypeError, ValueError):
                port_int = None
            nodes_payload.append({
                "id": asset.asset_id,
                "asset_id": asset.asset_id,
                "name": asset.name,
                "asset_type": asset.asset_type,
                "environment": asset.environment,
                "status": asset.status,
                "service": cfg.get("service"),
                "hostname": cfg.get("hostname"),
                "port": port_int,
            })

        edges_payload = []
        for edge in edges:
            tok = token_map.get(edge.honeytoken_id)
            edges_payload.append({
                "id": edge.id,
                "source": edge.source_asset_id,
                "target": edge.target_asset_id,
                "source_asset_id": edge.source_asset_id,
                "target_asset_id": edge.target_asset_id,
                "honeytoken_id": edge.honeytoken_id,
                "honeytoken_type": tok.token_type if tok else None,
                "token_value_masked": tok.token_value_masked if tok else None,
                "placement_path": edge.placement_path,
                "description": edge.description,
                "status": edge.status,
                "trigger_count": edge.trigger_count,
                "artifact_type": edge.artifact_type,
                "created_at": edge.created_at,
                "last_triggered_at": edge.last_triggered_at,
            })

        return {
            "tenant_id": self.tenant_id,
            "nodes": nodes_payload,
            "edges": edges_payload,
            "summary": {
                "node_count": len(nodes_payload),
                "edge_count": len(edges_payload),
                "active_edges": active_edges,
                "triggered_edges": triggered_edges,
                "revoked_edges": revoked_edges,
                "total_triggers": total_triggers,
                "incident_count": incident_count,
            },
        }

    def delete_breadcrumb(self, link_id: str, hard_delete: bool = False) -> bool:
        """Soft-revokes or hard-deletes a breadcrumb link with strict tenant isolation."""
        link = self.get_breadcrumb(link_id)
        if not link:
            return False

        if hard_delete:
            self.db.delete(link)
        else:
            now = datetime.now(timezone.utc)
            link.status = BreadcrumbStatus.REVOKED.value
            meta = dict(link.link_metadata or {})
            meta["revoked_at"] = now.isoformat()
            link.link_metadata = meta
            link.updated_at = now

        self.db.commit()
        logger.info(
            "%s breadcrumb link %s for tenant %s",
            "Deleted" if hard_delete else "Revoked",
            link_id,
            self.tenant_id,
        )
        return True

    def list_incidents(
        self,
        page: int = 1,
        page_size: int = 20,
        breadcrumb_link_id: Optional[str] = None,
        source_ip: Optional[str] = None,
    ) -> Tuple[List[LateralMovementIncident], int]:
        """Lists correlated lateral movement incidents strictly scoped to self.tenant_id."""
        query = self.db.query(LateralMovementIncident).filter(
            LateralMovementIncident.tenant_id == self.tenant_id
        )
        if breadcrumb_link_id:
            query = query.filter(LateralMovementIncident.breadcrumb_link_id == breadcrumb_link_id.strip())
        if source_ip:
            query = query.filter(LateralMovementIncident.source_ip == source_ip.strip())

        query = query.order_by(desc(LateralMovementIncident.detected_at))
        total = query.count()
        offset = (page - 1) * page_size
        items = query.offset(offset).limit(page_size).all()
        return items, total


class BreadcrumbCorrelationService:
    """Detects cross-service lateral movement during event ingestion with zero false positives."""

    def __init__(self, db: Session):
        self.db = db

    @staticmethod
    def _extract_candidate_paths(event: AttackEvent) -> List[str]:
        """Extracts normalized path/command/url strings from an event's activity and metadata."""
        candidates: List[str] = []
        for container in (event.activity or {}, event.metadata_ or {}):
            if not isinstance(container, dict):
                continue
            for key in _PATH_KEYS:
                val = container.get(key)
                if isinstance(val, str) and val.strip():
                    candidates.append(val.strip().replace("\\", "/").lower())
        return candidates

    @classmethod
    def _matches_placement_path(cls, event: AttackEvent, placement_path: str) -> bool:
        """Checks whether an event accessed the specified bait placement path."""
        clean_path = placement_path.strip().replace("\\", "/").lower()
        if not clean_path:
            return False
        basename = PurePosixPath(clean_path).name

        candidates = cls._extract_candidate_paths(event)
        for text in candidates:
            if clean_path in text:
                return True
            if basename and len(basename) >= 4:
                # Exact filename match or command token match for basename (e.g., "cat .env")
                if text == basename:
                    return True
                for token in text.split():
                    if token.strip("\"'`;,&|()") == basename:
                        return True
        return False

    def _resolve_honeytoken(self, tenant_id: str, metadata: Dict[str, Any]) -> Optional[Honeytoken]:
        """Resolves a honeytoken strictly inside tenant_id using token_id or SHA-256 token_hash."""
        raw_token_id = metadata.get("honeytoken_id")
        if raw_token_id:
            token = self.db.query(Honeytoken).filter(
                Honeytoken.token_id == str(raw_token_id).strip(),
                Honeytoken.tenant_id == tenant_id,
            ).first()
            if token:
                return token

        raw_token_hash = metadata.get("token_hash")
        if raw_token_hash:
            token = self.db.query(Honeytoken).filter(
                Honeytoken.token_hash == str(raw_token_hash).strip().lower(),
                Honeytoken.tenant_id == tenant_id,
            ).first()
            if token:
                return token

        return None

    def _find_source_event(
        self,
        link: BreadcrumbLink,
        target_event: AttackEvent,
    ) -> Tuple[Optional[AttackEvent], Optional[str]]:
        """Finds the highest-confidence prior source event linked to this breadcrumb edge."""
        target_ts = ensure_utc(target_event.timestamp)
        window_seconds = max(1, int(settings.BREADCRUMB_CORRELATION_WINDOW_SECONDS))
        window_start = target_ts - timedelta(seconds=window_seconds)

        candidates = self.db.query(AttackEvent).filter(
            AttackEvent.tenant_id == target_event.tenant_id,
            AttackEvent.asset_id == link.source_asset_id,
            AttackEvent.event_id != target_event.event_id,
        ).order_by(desc(AttackEvent.timestamp)).limit(_CANDIDATE_EVENT_SCAN_LIMIT).all()

        recent_candidates: List[AttackEvent] = []
        for cand in candidates:
            cand_ts = ensure_utc(cand.timestamp)
            if window_start <= cand_ts <= target_ts:
                recent_candidates.append(cand)

        if not recent_candidates:
            return None, None

        # Tier 1: Same session + exact placement_path hit
        if target_event.session_id:
            for cand in recent_candidates:
                if cand.session_id == target_event.session_id and self._matches_placement_path(cand, link.placement_path):
                    return cand, CorrelationMatchType.SAME_SESSION_PATH.value

        # Tier 2: Same attacker IP + exact placement_path hit
        for cand in recent_candidates:
            if cand.source_ip == target_event.source_ip and self._matches_placement_path(cand, link.placement_path):
                return cand, CorrelationMatchType.SAME_IP_PATH.value

        # Tier 3: Same attacker IP previously interacted with source_asset_id within window
        for cand in recent_candidates:
            if cand.source_ip == target_event.source_ip:
                return cand, CorrelationMatchType.SAME_IP_ASSET.value

        # Tier 4: Any recent session accessed the exact placement_path (proxy/pivot IP switch)
        if settings.BREADCRUMB_ALLOW_CROSS_IP_CORRELATION:
            for cand in recent_candidates:
                if self._matches_placement_path(cand, link.placement_path):
                    return cand, CorrelationMatchType.CROSS_IP_RECENT_PATH.value

        return None, None

    def _add_mitre_mappings(
        self,
        target_event: AttackEvent,
        source_event: AttackEvent,
        link: BreadcrumbLink,
        token: Honeytoken,
    ) -> List[str]:
        """Adds deduplicated MITRE ATT&CK lateral movement mappings to target_event."""
        existing_ids = {
            row[0]
            for row in self.db.query(MitreMapping.technique_id).filter(
                MitreMapping.event_id == target_event.event_id
            ).all()
        }

        service_lower = (target_event.source_service or "").lower()
        remote_service_id = "T1021.004" if service_lower == "ssh" else "T1021"
        remote_service_name = (
            "Remote Services: SSH" if service_lower == "ssh" else "Remote Services"
        )

        desired = [
            (
                "T1078",
                "Valid Accounts",
                "Initial Access / Defense Evasion / Lateral Movement",
                0.97,
                (
                    f"Honeytoken '{token.token_id}' ({token.token_value_masked}) obtained from "
                    f"'{link.source_asset_id}' was used on '{link.target_asset_id}' by {target_event.source_ip}"
                ),
            ),
            (
                "T1552.001",
                "Unsecured Credentials: Credentials In Files",
                "Credential Access",
                0.95,
                (
                    f"Prior access event '{source_event.event_id}' on '{link.source_asset_id}' "
                    f"preceded credential reuse from placement path '{link.placement_path}'"
                ),
            ),
            (
                remote_service_id,
                remote_service_name,
                "Lateral Movement",
                0.95 if service_lower == "ssh" else 0.90,
                (
                    f"Cross-service pivot from '{link.source_asset_id}' ({source_event.source_service.upper()}) "
                    f"to '{link.target_asset_id}' ({target_event.source_service.upper()}) detected via breadcrumb '{link.id}'"
                ),
            ),
        ]

        attached_ids: List[str] = []
        for tech_id, tech_name, tactic, confidence, evidence in desired:
            attached_ids.append(tech_id)
            if tech_id not in existing_ids:
                self.db.add(
                    MitreMapping(
                        event_id=target_event.event_id,
                        technique_id=tech_id,
                        technique_name=tech_name,
                        tactic=tactic,
                        confidence=confidence,
                        evidence=evidence,
                        mapping_source="breadcrumb_correlator",
                    )
                )
                existing_ids.add(tech_id)

        return attached_ids

    def correlate_event(
        self,
        target_event: AttackEvent,
        attacker_profile: Optional[AttackerProfile] = None,
        session: Optional[AttackerSession] = None,
    ) -> List[LateralMovementIncident]:
        """Evaluates a persisted (flushed) target event for breadcrumb-linked lateral movement.

        Does NOT commit the transaction; caller (IngestionService) commits atomically.
        """
        metadata = target_event.metadata_ or {}
        token = self._resolve_honeytoken(target_event.tenant_id, metadata)
        if not token:
            return []

        now = datetime.now(timezone.utc)
        target_ts = ensure_utc(target_event.timestamp)

        # Do not fire lateral movement incidents for revoked or expired honeytokens
        if token.status in (HoneytokenStatus.REVOKED.value, HoneytokenStatus.EXPIRED.value):
            return []
        if token.expires_at and ensure_utc(token.expires_at) <= target_ts:
            token.status = HoneytokenStatus.EXPIRED.value
            token.updated_at = now
            self.db.flush()
            return []

        links = self.db.query(BreadcrumbLink).filter(
            BreadcrumbLink.tenant_id == target_event.tenant_id,
            BreadcrumbLink.target_asset_id == target_event.asset_id,
            BreadcrumbLink.honeytoken_id == token.token_id,
            BreadcrumbLink.status.in_([BreadcrumbStatus.ACTIVE.value, BreadcrumbStatus.TRIGGERED.value]),
        ).all()
        if not links:
            return []

        created_incidents: List[LateralMovementIncident] = []
        incident_summaries: List[Dict[str, Any]] = []

        for link in links:
            # Idempotency: avoid duplicating an incident for the same link & target event
            existing_inc = self.db.query(LateralMovementIncident).filter(
                LateralMovementIncident.breadcrumb_link_id == link.id,
                LateralMovementIncident.target_event_id == target_event.event_id,
            ).first()
            if existing_inc:
                continue

            source_event, match_type = self._find_source_event(link, target_event)
            if not source_event or not match_type:
                # Zero false positives: do not create a lateral movement incident without source access
                continue

            # Update BreadcrumbLink status and trigger counters
            link.status = BreadcrumbStatus.TRIGGERED.value
            link.trigger_count += 1
            link.last_triggered_at = target_ts
            link.updated_at = now

            # Attach MITRE ATT&CK techniques
            mitre_ids = self._add_mitre_mappings(target_event, source_event, link, token)

            # Build safe, redacted kill-chain narrative (no raw credentials)
            source_ts_str = ensure_utc(source_event.timestamp).isoformat()
            target_ts_str = target_ts.isoformat()
            kill_chain_summary = (
                f"Active lateral movement detected ({match_type}): "
                f"IP {source_event.source_ip} accessed '{link.source_asset_id}' "
                f"({source_event.source_service.upper()}, event={source_event.event_id}, path='{link.placement_path}') "
                f"at {source_ts_str}, then IP {target_event.source_ip} reused honeytoken "
                f"'{token.token_id}' ({token.token_value_masked}) on '{link.target_asset_id}' "
                f"({target_event.source_service.upper()}, event={target_event.event_id}) at {target_ts_str}."
            )
            if source_event.source_ip != target_event.source_ip:
                kill_chain_summary += (
                    f" IP change detected (distributed pivot): "
                    f"{source_event.source_ip} -> {target_event.source_ip}."
                )

            incident = LateralMovementIncident(
                incident_id=f"lmi-{uuid.uuid4().hex[:12]}",
                tenant_id=target_event.tenant_id,
                breadcrumb_link_id=link.id,
                honeytoken_id=token.token_id,
                source_asset_id=link.source_asset_id,
                target_asset_id=link.target_asset_id,
                source_event_id=source_event.event_id,
                target_event_id=target_event.event_id,
                source_ip=target_event.source_ip,
                source_session_id=source_event.session_id,
                target_session_id=target_event.session_id,
                correlation_match_type=match_type,
                placement_path=link.placement_path,
                severity=SeverityLevel.CRITICAL.value,
                kill_chain_summary=kill_chain_summary,
                mitre_techniques=mitre_ids,
                detected_at=now,
                created_at=now,
            )
            self.db.add(incident)
            created_incidents.append(incident)

            incident_summaries.append({
                "incident_id": incident.incident_id,
                "breadcrumb_link_id": link.id,
                "honeytoken_id": token.token_id,
                "token_value_masked": token.token_value_masked,
                "source_asset_id": link.source_asset_id,
                "target_asset_id": link.target_asset_id,
                "source_event_id": source_event.event_id,
                "target_event_id": target_event.event_id,
                "placement_path": link.placement_path,
                "correlation_match_type": match_type,
                "severity": SeverityLevel.CRITICAL.value,
                "mitre_techniques": mitre_ids,
                "kill_chain_summary": kill_chain_summary,
            })

            logger.warning(
                "CRITICAL lateral movement detected: incident=%s tenant=%s link=%s source=%s target=%s match=%s",
                incident.incident_id,
                target_event.tenant_id,
                link.id,
                link.source_asset_id,
                link.target_asset_id,
                match_type,
            )

        if created_incidents:
            previous_severity = (target_event.severity or "low").lower()
            target_event.severity = SeverityLevel.CRITICAL.value

            # Reassign copy of metadata dict so SQLAlchemy tracks JSON update reliably
            updated_meta = dict(target_event.metadata_ or {})
            updated_meta["lateral_movement_detected"] = True
            updated_meta["lateral_movement"] = incident_summaries[0]
            if len(incident_summaries) > 1:
                updated_meta["lateral_movement_incidents"] = incident_summaries
            target_event.metadata_ = updated_meta

            # Ensure honeytoken status/tracking reflects trigger even if matched by token_hash
            if token.status == HoneytokenStatus.ACTIVE.value:
                token.status = HoneytokenStatus.TRIGGERED.value
            if not metadata.get("honeytoken_id"):
                token.trigger_count += 1
                token.last_triggered_at = target_ts
                token.updated_at = now

            # Escalate attacker profile & session
            if attacker_profile is not None:
                prev_idx = _SEVERITY_ORDER.index(previous_severity) if previous_severity in _SEVERITY_ORDER else 0
                curr_prof_idx = (
                    _SEVERITY_ORDER.index(attacker_profile.highest_severity)
                    if attacker_profile.highest_severity in _SEVERITY_ORDER
                    else 0
                )
                crit_idx = _SEVERITY_ORDER.index(SeverityLevel.CRITICAL.value)
                if curr_prof_idx < crit_idx:
                    attacker_profile.highest_severity = SeverityLevel.CRITICAL.value
                if prev_idx < crit_idx:
                    prev_weight = SEVERITY_WEIGHTS.get(previous_severity, 1.0)
                    crit_weight = SEVERITY_WEIGHTS[SeverityLevel.CRITICAL.value]
                    attacker_profile.risk_score = round(
                        (attacker_profile.risk_score or 0.0) + (crit_weight - prev_weight),
                        2,
                    )

            if session is not None:
                session.status = "escalated"

            self.db.flush()

        return created_incidents
