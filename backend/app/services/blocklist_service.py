"""Multi-tenant Threat Intel Blocklist aggregation, anti-self-DoS hygiene, and EDL/STIX renderers."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import ipaddress
import json
from typing import Any, Dict, List, Optional, Tuple, Union
import uuid

from sqlalchemy import desc, or_
from sqlalchemy.orm import Session

from backend.app.core.exceptions import CrossTenantAccessDeniedException
from backend.app.models.incident import Incident
from backend.app.models.threat_intel import BlocklistRule, ThreatFeedConfig
from backend.app.schemas.threat_intel import (
    VALID_FEED_SEVERITIES,
    BlocklistRuleCreate,
    BlocklistRuleType,
    ThreatFeedConfigUpdate,
    canonicalize_ip_or_cidr,
)
from backend.app.utils.timestamps import ensure_utc

IPNetwork = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]

_SEVERITY_RANK = {"NOISE": 0, "SUSPICIOUS": 1, "HIGH": 2, "CRITICAL": 3}
_MAX_INCIDENT_IDS_PER_ENTRY = 25
_STIX_NAMESPACE = uuid.UUID("5f6c3e2a-9a3b-4c7e-8a6b-2f7b1a9d4c10")

# Always-blocked dangerous / unroutable ranges regardless of tenant configuration
_ALWAYS_BLOCKED_V4: Tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.IPv4Network("0.0.0.0/8"),       # Unspecified / "this network" (incl. 0.0.0.0)
    ipaddress.IPv4Network("127.0.0.0/8"),     # Loopback
    ipaddress.IPv4Network("169.254.0.0/16"),  # Link-local / cloud metadata
    ipaddress.IPv4Network("224.0.0.0/4"),     # Multicast
    ipaddress.IPv4Network("240.0.0.0/4"),     # Reserved & broadcast (incl. 255.255.255.255)
)
_ALWAYS_BLOCKED_V6: Tuple[ipaddress.IPv6Network, ...] = (
    ipaddress.IPv6Network("::/128"),          # Unspecified
    ipaddress.IPv6Network("::1/128"),         # Loopback
    ipaddress.IPv6Network("fe80::/10"),       # Link-local
    ipaddress.IPv6Network("ff00::/8"),        # Multicast
)

# Private / internal ranges filtered by default unless include_private_ips=True.
# Uses explicit RFC 1918 / CGNAT / ULA definitions rather than Python 3.12+'s is_private
# so RFC 5737 documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32)
# are handled accurately in tests and staging demos.
_PRIVATE_V4: Tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
    ipaddress.IPv4Network("100.64.0.0/10"),   # RFC 6598 CGNAT
)
_PRIVATE_V6: Tuple[ipaddress.IPv6Network, ...] = (
    ipaddress.IPv6Network("fc00::/7"),        # RFC 4193 Unique Local Addresses
)


def parse_network(raw: str) -> Optional[IPNetwork]:
    """Safely parses an IPv4/IPv6 address or CIDR into a canonical IPNetwork."""
    if not raw or not isinstance(raw, str):
        return None
    cleaned = raw.strip()
    if not cleaned:
        return None
    try:
        if "/" in cleaned:
            return ipaddress.ip_network(cleaned, strict=False)
        addr = ipaddress.ip_address(cleaned)
        return ipaddress.ip_network(f"{addr}/{addr.max_prefixlen}", strict=False)
    except ValueError:
        return None


def format_network(net: IPNetwork) -> str:
    """Formats a host /32 or /128 without prefix length; keeps CIDR notation otherwise."""
    if net.prefixlen == net.max_prefixlen:
        return str(net.network_address)
    return str(net)


def is_always_blocked_network(net: IPNetwork) -> bool:
    """Returns True if network touches loopback, unspecified, link-local, multicast, or reserved space."""
    blocked_list = _ALWAYS_BLOCKED_V4 if net.version == 4 else _ALWAYS_BLOCKED_V6
    return any(net.overlaps(b) for b in blocked_list)


def is_private_network(net: IPNetwork) -> bool:
    """Returns True if network overlaps RFC 1918, CGNAT, or IPv6 ULA ranges."""
    priv_list = _PRIVATE_V4 if net.version == 4 else _PRIVATE_V6
    return any(net.overlaps(p) for p in priv_list)


def subtract_allowlist(candidate: IPNetwork, allow_nets: List[IPNetwork]) -> List[IPNetwork]:
    """Subtracts all same-family allowlist CIDRs from a candidate network."""
    remaining: List[IPNetwork] = [candidate]
    for allow_net in allow_nets:
        if allow_net.version != candidate.version:
            continue
        next_remaining: List[IPNetwork] = []
        for piece in remaining:
            if not piece.overlaps(allow_net):
                next_remaining.append(piece)
            elif piece.subnet_of(allow_net):  # type: ignore[arg-type]
                continue
            elif allow_net.subnet_of(piece):  # type: ignore[arg-type]
                next_remaining.extend(piece.address_exclude(allow_net))  # type: ignore[arg-type]
        remaining = next_remaining
        if not remaining:
            break
    return remaining


def compute_etag(payload_bytes: bytes) -> str:
    """Computes a deterministic quoted SHA-256 strong ETag for HTTP conditional caching."""
    digest = hashlib.sha256(payload_bytes).hexdigest()[:32]
    return f'"{digest}"'


class BlocklistService:
    """Tenant-scoped blocklist aggregation, rule management, rendering, and snippets."""

    def __init__(self, db: Session, tenant_id: str):
        self.db = db
        self.tenant_id = tenant_id.strip()

    # ------------------------------------------------------------------
    # Feed Policy Config
    # ------------------------------------------------------------------

    def get_config_record(self) -> Optional[ThreatFeedConfig]:
        return (
            self.db.query(ThreatFeedConfig)
            .filter(ThreatFeedConfig.tenant_id == self.tenant_id)
            .first()
        )

    def get_config(self) -> Dict[str, Any]:
        record = self.get_config_record()
        if record is not None:
            return record.to_dict()
        return {
            "tenant_id": self.tenant_id,
            "min_severity": "HIGH",
            "ttl_hours": 168,
            "include_private_ips": False,
            "include_resolved": False,
            "max_entries": 10000,
            "created_at": None,
            "updated_at": None,
        }

    def update_config(self, payload: ThreatFeedConfigUpdate) -> Dict[str, Any]:
        record = self.get_config_record()
        now = datetime.now(timezone.utc)
        if record is None:
            record = ThreatFeedConfig(
                tenant_id=self.tenant_id,
                min_severity="HIGH",
                ttl_hours=168,
                include_private_ips=False,
                include_resolved=False,
                max_entries=10000,
                created_at=now,
                updated_at=now,
            )
            self.db.add(record)

        for field, value in payload.model_dump(exclude_unset=True).items():
            if value is not None:
                setattr(record, field, value)
        record.updated_at = now
        self.db.commit()
        self.db.refresh(record)
        return record.to_dict()

    # ------------------------------------------------------------------
    # Allowlist / Manual Block Rules
    # ------------------------------------------------------------------

    def list_rules(self, rule_type: Optional[str] = None) -> List[BlocklistRule]:
        query = self.db.query(BlocklistRule).filter(BlocklistRule.tenant_id == self.tenant_id)
        if rule_type:
            clean = rule_type.strip().lower()
            if clean not in (BlocklistRuleType.ALLOW.value, BlocklistRuleType.BLOCK.value):
                raise ValueError("rule_type must be 'allow' or 'block'")
            query = query.filter(BlocklistRule.rule_type == clean)
        return query.order_by(desc(BlocklistRule.created_at)).all()

    def create_rule(self, payload: BlocklistRuleCreate) -> BlocklistRule:
        canonical = canonicalize_ip_or_cidr(payload.cidr_or_ip)
        now = datetime.now(timezone.utc)
        rule = BlocklistRule(
            rule_id=f"blr-{uuid.uuid4().hex[:12]}",
            tenant_id=self.tenant_id,
            rule_type=payload.rule_type.value,
            cidr_or_ip=canonical,
            reason=payload.reason.strip() if payload.reason else None,
            expires_at=ensure_utc(payload.expires_at) if payload.expires_at else None,
            created_at=now,
        )
        self.db.add(rule)
        self.db.commit()
        self.db.refresh(rule)
        return rule

    def delete_rule(self, rule_id: str) -> bool:
        clean_id = rule_id.strip()
        rule = self.db.query(BlocklistRule).filter(BlocklistRule.rule_id == clean_id).first()
        if not rule:
            return False
        if rule.tenant_id != self.tenant_id:
            raise CrossTenantAccessDeniedException(
                f"Access denied: blocklist rule '{clean_id}' belongs to another tenant"
            )
        self.db.delete(rule)
        self.db.commit()
        return True

    # ------------------------------------------------------------------
    # Aggregation & Anti-Self-DoS Hygiene
    # ------------------------------------------------------------------

    def build_blocklist(
        self,
        *,
        min_severity_override: Optional[str] = None,
        ttl_hours_override: Optional[int] = None,
        now: Optional[datetime] = None,
        sort_for_text: bool = False,
    ) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
        """Aggregates tenant incidents and manual block rules with strict hygiene & allowlist precedence."""
        current_time = ensure_utc(now) if now is not None else datetime.now(timezone.utc)
        cfg = self.get_config()

        effective_sev = str(cfg["min_severity"]).upper()
        if min_severity_override:
            clean_sev = min_severity_override.strip().upper()
            if clean_sev not in VALID_FEED_SEVERITIES:
                raise ValueError(
                    f"Invalid min_severity '{min_severity_override}'. Must be one of {list(VALID_FEED_SEVERITIES)}"
                )
            effective_sev = clean_sev

        effective_ttl = int(cfg["ttl_hours"])
        if ttl_hours_override is not None:
            if not (1 <= int(ttl_hours_override) <= 8760):
                raise ValueError("ttl_hours must be between 1 and 8760")
            effective_ttl = int(ttl_hours_override)

        include_private = bool(cfg["include_private_ips"])
        include_resolved = bool(cfg["include_resolved"])
        max_entries = int(cfg["max_entries"])
        cutoff = current_time - timedelta(hours=effective_ttl)

        min_rank = _SEVERITY_RANK[effective_sev]
        allowed_sevs = [s for s, r in _SEVERITY_RANK.items() if r >= min_rank]

        # 1. Fetch active tenant allowlist & manual block rules
        active_rules = (
            self.db.query(BlocklistRule)
            .filter(
                BlocklistRule.tenant_id == self.tenant_id,
                or_(BlocklistRule.expires_at.is_(None), BlocklistRule.expires_at > current_time),
            )
            .all()
        )
        allow_nets: List[IPNetwork] = []
        manual_blocks: List[Tuple[IPNetwork, BlocklistRule]] = []
        for rule in active_rules:
            net = parse_network(rule.cidr_or_ip)
            if net is None:
                continue
            if rule.rule_type == BlocklistRuleType.ALLOW.value:
                allow_nets.append(net)
            elif rule.rule_type == BlocklistRuleType.BLOCK.value:
                manual_blocks.append((net, rule))

        # 2. Fetch eligible tenant-scoped incidents
        inc_query = self.db.query(Incident).filter(
            Incident.tenant_id == self.tenant_id,
            Incident.severity.in_(allowed_sevs),
            Incident.status != "false_positive",
            Incident.last_seen_at >= cutoff,
        )
        if not include_resolved:
            inc_query = inc_query.filter(Incident.status != "resolved")
        incidents = inc_query.all()

        aggregated: Dict[str, Dict[str, Any]] = {}
        net_by_key: Dict[str, IPNetwork] = {}

        def _merge_entry(
            net: IPNetwork,
            *,
            source: str,
            severity: str,
            risk_score: int,
            first_seen: datetime,
            last_seen: datetime,
            expires_at: datetime,
            incident_id: Optional[str] = None,
            mitre_list: Optional[List[str]] = None,
            reason: Optional[str] = None,
        ) -> None:
            key = format_network(net)
            existing = aggregated.get(key)
            if existing is None:
                net_by_key[key] = net
                aggregated[key] = {
                    "indicator": key,
                    "ip_version": net.version,
                    "is_cidr": net.prefixlen != net.max_prefixlen,
                    "source": source,
                    "highest_severity": severity,
                    "max_risk_score": int(risk_score),
                    "incident_count": 1 if incident_id else 0,
                    "incident_ids": [incident_id] if incident_id else [],
                    "mitre_techniques": sorted({str(t) for t in (mitre_list or []) if t}),
                    "reason": reason,
                    "first_seen_at": first_seen,
                    "last_seen_at": last_seen,
                    "expires_at": expires_at,
                }
                return

            if source not in existing["source"]:
                existing["source"] = f"{existing['source']}+{source}" if source == "manual_block" else f"{source}+{existing['source']}"
            if _SEVERITY_RANK.get(severity, 0) > _SEVERITY_RANK.get(existing["highest_severity"], 0):
                existing["highest_severity"] = severity
            existing["max_risk_score"] = max(existing["max_risk_score"], int(risk_score))
            if incident_id:
                existing["incident_count"] += 1
                if incident_id not in existing["incident_ids"] and len(existing["incident_ids"]) < _MAX_INCIDENT_IDS_PER_ENTRY:
                    existing["incident_ids"].append(incident_id)
            if mitre_list:
                existing["mitre_techniques"] = sorted(
                    set(existing["mitre_techniques"]).union(str(t) for t in mitre_list if t)
                )
            if reason and not existing["reason"]:
                existing["reason"] = reason
            if first_seen < existing["first_seen_at"]:
                existing["first_seen_at"] = first_seen
            if last_seen > existing["last_seen_at"]:
                existing["last_seen_at"] = last_seen
            if expires_at > existing["expires_at"]:
                existing["expires_at"] = expires_at

        # 3. Apply anti-self-DoS hygiene + allowlist subtraction on incidents
        for inc in incidents:
            raw_net = parse_network(inc.attacker_ip)
            if raw_net is None:
                continue
            if is_always_blocked_network(raw_net):
                continue
            if not include_private and is_private_network(raw_net):
                continue

            surviving = subtract_allowlist(raw_net, allow_nets)
            if not surviving:
                continue

            first_dt = ensure_utc(inc.first_seen_at)
            last_dt = ensure_utc(inc.last_seen_at)
            exp_dt = last_dt + timedelta(hours=effective_ttl)
            inc_sev = (inc.severity or "HIGH").upper()
            for net in surviving:
                _merge_entry(
                    net,
                    source="incident",
                    severity=inc_sev,
                    risk_score=int(inc.risk_score or 0),
                    first_seen=first_dt,
                    last_seen=last_dt,
                    expires_at=exp_dt,
                    incident_id=inc.id,
                    mitre_list=inc.mitre_techniques or [],
                )

        # 4. Merge active manual block rules (still obeying safety & allowlist precedence)
        for raw_net, rule in manual_blocks:
            if is_always_blocked_network(raw_net):
                continue
            if not include_private and is_private_network(raw_net):
                continue

            surviving = subtract_allowlist(raw_net, allow_nets)
            if not surviving:
                continue

            created_dt = ensure_utc(rule.created_at)
            exp_dt = ensure_utc(rule.expires_at) if rule.expires_at else created_dt + timedelta(hours=effective_ttl)
            for net in surviving:
                _merge_entry(
                    net,
                    source="manual_block",
                    severity="HIGH",
                    risk_score=80,
                    first_seen=created_dt,
                    last_seen=created_dt,
                    expires_at=exp_dt,
                    reason=rule.reason or "Manual blocklist override",
                )

        # 5. Deterministic ordering & entry cap
        items = list(aggregated.values())
        if sort_for_text:
            items.sort(
                key=lambda e: (
                    e["ip_version"],
                    int(net_by_key[e["indicator"]].network_address),
                    net_by_key[e["indicator"]].prefixlen,
                )
            )
        else:
            items.sort(
                key=lambda e: (
                    -e["max_risk_score"],
                    e["ip_version"],
                    int(net_by_key[e["indicator"]].network_address),
                    net_by_key[e["indicator"]].prefixlen,
                )
            )

        items = items[:max_entries]

        # Stable timestamp derived from feed data so JSON/STIX ETags stay deterministic across polls
        if items:
            generated_at = max(e["last_seen_at"] for e in items)
        else:
            cfg_updated = cfg.get("updated_at")
            generated_at = ensure_utc(cfg_updated) if cfg_updated else datetime(1970, 1, 1, tzinfo=timezone.utc)

        meta = {
            "tenant_id": self.tenant_id,
            "generated_at": generated_at,
            "count": len(items),
            "min_severity": effective_sev,
            "ttl_hours": effective_ttl,
        }
        return items, meta

    # ------------------------------------------------------------------
    # Output Renderers (EDL Text, JSON, STIX 2.1)
    # ------------------------------------------------------------------

    @staticmethod
    def render_text(
        entries: List[Dict[str, Any]],
        meta: Dict[str, Any],
        *,
        include_comments: bool = False,
    ) -> bytes:
        lines: List[str] = []
        if include_comments:
            lines.append(f"# DRISHTI EDL Blocklist Feed | tenant={meta['tenant_id']}")
            lines.append(
                f"# min_severity={meta['min_severity']} ttl_hours={meta['ttl_hours']} count={meta['count']}"
            )
        for entry in entries:
            lines.append(entry["indicator"])
        content = ("\n".join(lines) + "\n") if lines else ""
        return content.encode("utf-8")

    @staticmethod
    def render_json(entries: List[Dict[str, Any]], meta: Dict[str, Any]) -> bytes:
        payload = {
            "tenant_id": meta["tenant_id"],
            "generated_at": meta["generated_at"].isoformat(),
            "count": meta["count"],
            "min_severity": meta["min_severity"],
            "ttl_hours": meta["ttl_hours"],
            "entries": [
                {
                    **entry,
                    "first_seen_at": entry["first_seen_at"].isoformat(),
                    "last_seen_at": entry["last_seen_at"].isoformat(),
                    "expires_at": entry["expires_at"].isoformat(),
                }
                for entry in entries
            ],
        }
        return json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")

    @staticmethod
    def render_stix_bundle(entries: List[Dict[str, Any]], meta: Dict[str, Any]) -> bytes:
        """Constructs a deterministic, standards-compliant STIX 2.1 bundle in pure Python."""
        objects: List[Dict[str, Any]] = []
        for entry in entries:
            indicator_val = entry["indicator"]
            addr_type = "ipv6-addr" if entry["ip_version"] == 6 else "ipv4-addr"
            pattern = f"[{addr_type}:value = '{indicator_val}']"
            ind_uuid = uuid.uuid5(_STIX_NAMESPACE, f"{meta['tenant_id']}:{indicator_val}")

            ext_refs = [
                {
                    "source_name": "mitre-attack",
                    "external_id": tech_id,
                    "url": f"https://attack.mitre.org/techniques/{tech_id.replace('.', '/')}/",
                }
                for tech_id in entry.get("mitre_techniques") or []
            ]

            indicator_obj: Dict[str, Any] = {
                "type": "indicator",
                "spec_version": "2.1",
                "id": f"indicator--{ind_uuid}",
                "created": entry["first_seen_at"].strftime("%Y-%m-%dT%H:%M:%S.000Z"),
                "modified": entry["last_seen_at"].strftime("%Y-%m-%dT%H:%M:%S.000Z"),
                "name": f"DRISHTI Attacker {indicator_val}",
                "description": (
                    entry.get("reason")
                    or f"Confirmed {entry['highest_severity']} honeypot attacker ({entry['incident_count']} incident(s))"
                ),
                "indicator_types": ["malicious-activity"],
                "pattern": pattern,
                "pattern_type": "stix",
                "pattern_version": "2.1",
                "valid_from": entry["first_seen_at"].strftime("%Y-%m-%dT%H:%M:%S.000Z"),
                "valid_until": entry["expires_at"].strftime("%Y-%m-%dT%H:%M:%S.000Z"),
                "confidence": max(0, min(100, int(entry["max_risk_score"]))),
                "labels": [entry["highest_severity"].lower(), entry["source"]],
            }
            if ext_refs:
                indicator_obj["external_references"] = ext_refs
            objects.append(indicator_obj)

        bundle_seed = f"{meta['tenant_id']}:{meta['generated_at'].isoformat()}:{','.join(e['indicator'] for e in entries)}"
        bundle_id = f"bundle--{uuid.uuid5(_STIX_NAMESPACE, bundle_seed)}"
        bundle = {
            "type": "bundle",
            "id": bundle_id,
            "objects": objects,
        }
        return json.dumps(bundle, separators=(",", ":"), sort_keys=True).encode("utf-8")

    # ------------------------------------------------------------------
    # Integration Snippets (Placeholder Only — Never Embeds Secrets)
    # ------------------------------------------------------------------

    def build_snippets(self, base_url: str) -> Dict[str, Any]:
        clean_base = base_url.rstrip("/")
        text_url = f"{clean_base}/api/v1/threat-intel/blocklist?format=text"
        json_url = f"{clean_base}/api/v1/threat-intel/blocklist?format=json"
        stix_url = f"{clean_base}/api/v1/threat-intel/blocklist?format=stix"
        placeholder = "<DRISHTI_FEED_TOKEN>"

        return {
            "tenant_id": self.tenant_id,
            "feed_url_text": text_url,
            "feed_url_json": json_url,
            "feed_url_stix": stix_url,
            "token_placeholder": placeholder,
            "snippets": {
                "palo_alto_edl": (
                    "# Palo Alto PAN-OS External Dynamic List (IP List)\n"
                    f"# Source URL: {text_url}\n"
                    "# Auth Header: Custom Header -> X-Drishti-Feed-Token: <DRISHTI_FEED_TOKEN>\n"
                    "# (Or Authentication Method: Bearer Token -> <DRISHTI_FEED_TOKEN>)\n"
                    "# Refresh Rate: Hourly (respects ETag / 304 Not Modified)"
                ),
                "cloudflare_ip_list": (
                    "# Sync DRISHTI JSON feed into a Cloudflare Account IP List\n"
                    f"curl -sfS -H 'Authorization: Bearer {placeholder}' '{json_url}' \\\n"
                    "  | jq -c '[.entries[] | {ip: .indicator, comment: (\"DRISHTI \" + .highest_severity)}]' \\\n"
                    "  | curl -sfS -X PUT 'https://api.cloudflare.com/client/v4/accounts/<ACCOUNT_ID>/rules/lists/<LIST_ID>/items' \\\n"
                    "      -H 'Authorization: Bearer <CLOUDFLARE_API_TOKEN>' \\\n"
                    "      -H 'Content-Type: application/json' --data-binary @-"
                ),
                "aws_waf_ip_set": (
                    "# Fetch DRISHTI EDL IPs and update an AWS WAFv2 IP Set\n"
                    f"IPS=$(curl -sfS -H 'X-Drishti-Feed-Token: {placeholder}' '{text_url}' \\\n"
                    "  | awk 'NF{print ($0 ~ /:/ ? $0\"/128\" : ($0 ~ /\\// ? $0 : $0\"/32\"))}' | jq -R . | jq -s .)\n"
                    "LOCK=$(aws wafv2 get-ip-set --name drishti-blocklist --scope REGIONAL --id <IP_SET_ID> --query LockToken --output text)\n"
                    "aws wafv2 update-ip-set --name drishti-blocklist --scope REGIONAL --id <IP_SET_ID> \\\n"
                    "  --lock-token \"$LOCK\" --addresses \"$IPS\""
                ),
                "nginx_deny_sync": (
                    "#!/usr/bin/env bash\n"
                    "set -euo pipefail\n"
                    f"TMP=$(mktemp)\n"
                    f"curl -sfS -H 'X-Drishti-Feed-Token: {placeholder}' '{text_url}' \\\n"
                    "  | awk 'NF{print \"deny \" $0 \";\"}' > \"$TMP\"\n"
                    "mv \"$TMP\" /etc/nginx/conf.d/drishti_blocklist.conf\n"
                    "nginx -t && systemctl reload nginx"
                ),
            },
        }
