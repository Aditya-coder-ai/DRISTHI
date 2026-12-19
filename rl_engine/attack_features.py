"""Deterministic MITRE ATT&CK feature encoding for DRISHTI LinUCB v2 (schema 2.0).

Feature vector layout (STATE_DIM_V2 = 51, all float64, bounded in [0.0, 1.0]):
  [0..17]   (18): Preserved v1 SessionState.to_vector() features (unchanged)
  [18..24]   (7): Binary observed tactic indicators (SUPPORTED_TACTICS)
  [25..35]  (11): Binary observed technique indicators (SUPPORTED_TECHNIQUES)
  [36..39]   (4): Normalized unseen-technique hash buckets (blake2b, NOT Python hash())
  [40..46]   (7): Binary recent tactic indicators (SUPPORTED_TACTICS)
  [47..50]   (4): Normalized ATT&CK diversity/recency/frequency summaries:
                  - unique_tactics_count_norm       (len / 7)
                  - total_technique_occurrences_norm (log1p(sum) / log1p(50))
                  - recent_unique_techniques_norm   (len(set(recent)) / 5)
                  - max_technique_frequency_norm    (log1p(max) / log1p(20))
"""

from __future__ import annotations

import hashlib
import math
import re
from typing import Dict, Iterable, List, Mapping, Optional, Sequence, Tuple
import numpy as np

from rl_engine.schemas import FEATURE_NAMES, STATE_DIM

ATTACK_FEATURE_SCHEMA_VERSION = "2.0"

# Canonical sorted tactic vocabulary emitted by DRISHTI MitreService & BreadcrumbService
SUPPORTED_TACTICS: Tuple[str, ...] = (
    "Credential Access",
    "Defense Evasion",
    "Discovery",
    "Execution",
    "Exfiltration",
    "Initial Access",
    "Lateral Movement",
)
_TACTIC_CANONICAL_MAP: Dict[str, str] = {t.lower(): t for t in SUPPORTED_TACTICS}

# Fixed, deterministically sorted DRISHTI technique vocabulary
SUPPORTED_TECHNIQUES: Tuple[str, ...] = (
    "T1021",
    "T1021.004",
    "T1046",
    "T1048",
    "T1059.004",
    "T1078",
    "T1082",
    "T1083",
    "T1110.001",
    "T1552",
    "T1552.001",
)
_TECHNIQUE_SET = frozenset(SUPPORTED_TECHNIQUES)

UNKNOWN_TECHNIQUE_BUCKETS = 4
RECENT_WINDOW_SIZE = 5
_TOTAL_OCCURRENCE_CAP = 50.0
_MAX_FREQ_CAP = 20.0
_TACTIC_SPLIT_RE = re.compile(r"[/,;]+")


def _slug(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", name.strip().lower()).strip("_")


FEATURE_NAMES_V2: Tuple[str, ...] = (
    *FEATURE_NAMES,
    *[f"tactic_{_slug(t)}" for t in SUPPORTED_TACTICS],
    *[f"tech_{_slug(tid)}" for tid in SUPPORTED_TECHNIQUES],
    *[f"unknown_tech_bucket_{i}" for i in range(UNKNOWN_TECHNIQUE_BUCKETS)],
    *[f"recent_tactic_{_slug(t)}" for t in SUPPORTED_TACTICS],
    "unique_tactics_count_norm",
    "total_technique_occurrences_norm",
    "recent_unique_techniques_norm",
    "max_technique_frequency_norm",
)

STATE_DIM_V2 = len(FEATURE_NAMES_V2)  # 51
assert STATE_DIM_V2 == STATE_DIM + len(SUPPORTED_TACTICS) + len(SUPPORTED_TECHNIQUES) + UNKNOWN_TECHNIQUE_BUCKETS + len(SUPPORTED_TACTICS) + 4


def _norm_log1p(value: float, cap: float) -> float:
    safe_val = max(0.0, float(value))
    if not math.isfinite(safe_val):
        return 1.0
    return float(min(1.0, math.log1p(safe_val) / math.log1p(cap)))


def normalize_technique_id(raw: Optional[str]) -> Optional[str]:
    """Normalizes a MITRE ATT&CK technique ID (e.g., 't1078 ' -> 'T1078')."""
    if not raw or not isinstance(raw, str):
        return None
    cleaned = raw.strip().upper()
    return cleaned if cleaned else None


def parse_tactics(raw_tactic: Optional[str]) -> List[str]:
    """Splits single or multi-tactic strings (e.g., 'Initial Access / Defense Evasion').

    Preserves canonical casing for known tactics and deterministic order with deduplication.
    """
    if not raw_tactic or not isinstance(raw_tactic, str):
        return []
    result: List[str] = []
    seen = set()
    for part in _TACTIC_SPLIT_RE.split(raw_tactic):
        cleaned = " ".join(part.strip().split())
        if not cleaned:
            continue
        canonical = _TACTIC_CANONICAL_MAP.get(cleaned.lower(), cleaned)
        if canonical not in seen:
            seen.add(canonical)
            result.append(canonical)
    return result


def unknown_technique_bucket(technique_id: str, num_buckets: int = UNKNOWN_TECHNIQUE_BUCKETS) -> int:
    """Deterministically maps an unseen technique ID to [0, num_buckets - 1] via blake2b.

    Avoids Python's built-in hash() because PYTHONHASHSEED varies across processes.
    """
    norm = (normalize_technique_id(technique_id) or "").encode("utf-8")
    digest = hashlib.blake2b(norm, digest_size=8).digest()
    return int.from_bytes(digest, byteorder="big", signed=False) % int(num_buckets)


def build_attack_feature_vector(
    *,
    base_v1_vector: np.ndarray,
    observed_techniques: Sequence[str],
    observed_tactics: Sequence[str],
    technique_counts: Mapping[str, int],
    tactic_counts: Mapping[str, int],
    recent_techniques: Sequence[str],
    recent_tactics: Sequence[str],
) -> np.ndarray:
    """Builds the deterministic fixed-length 51-dim ATT&CK-aware feature vector (schema 2.0)."""
    base = np.asarray(base_v1_vector, dtype=np.float64).reshape(-1)
    if base.shape[0] != STATE_DIM:
        raise ValueError(f"Expected v1 base vector of length {STATE_DIM}, got {base.shape[0]}")

    vec = np.zeros(STATE_DIM_V2, dtype=np.float64)
    vec[:STATE_DIM] = base

    offset = STATE_DIM

    # 1. Binary observed tactics (7 dims)
    norm_tactics = {
        t
        for raw in observed_tactics
        for t in parse_tactics(raw)
    }
    for raw_t, cnt in tactic_counts.items():
        if cnt > 0:
            norm_tactics.update(parse_tactics(raw_t))
    for i, tactic in enumerate(SUPPORTED_TACTICS):
        if tactic in norm_tactics:
            vec[offset + i] = 1.0
    offset += len(SUPPORTED_TACTICS)

    # 2. Binary supported techniques (11 dims) + 3. Unseen blake2b buckets (4 dims)
    known_seen = set()
    unknown_bucket_counts = [0] * UNKNOWN_TECHNIQUE_BUCKETS
    total_tech_occurrences = 0
    max_tech_freq = 0

    for raw_tid in observed_techniques:
        tid = normalize_technique_id(raw_tid)
        if not tid:
            continue
        if tid in _TECHNIQUE_SET:
            known_seen.add(tid)

    counted_any = False
    for raw_tid, raw_cnt in technique_counts.items():
        tid = normalize_technique_id(raw_tid)
        cnt = max(0, int(raw_cnt or 0))
        if not tid or cnt <= 0:
            continue
        counted_any = True
        total_tech_occurrences += cnt
        max_tech_freq = max(max_tech_freq, cnt)
        if tid in _TECHNIQUE_SET:
            known_seen.add(tid)
        else:
            b_idx = unknown_technique_bucket(tid)
            unknown_bucket_counts[b_idx] += cnt

    # If caller populated observed_techniques without technique_counts, still bucket unseen IDs
    if not counted_any:
        for raw_tid in observed_techniques:
            tid = normalize_technique_id(raw_tid)
            if tid and tid not in _TECHNIQUE_SET:
                b_idx = unknown_technique_bucket(tid)
                unknown_bucket_counts[b_idx] += 1
        total_tech_occurrences = len({normalize_technique_id(t) for t in observed_techniques if normalize_technique_id(t)})
        max_tech_freq = 1 if total_tech_occurrences > 0 else 0

    for i, tid in enumerate(SUPPORTED_TECHNIQUES):
        if tid in known_seen:
            vec[offset + i] = 1.0
    offset += len(SUPPORTED_TECHNIQUES)

    for b_idx in range(UNKNOWN_TECHNIQUE_BUCKETS):
        if unknown_bucket_counts[b_idx] > 0:
            vec[offset + b_idx] = _norm_log1p(float(unknown_bucket_counts[b_idx]), 10.0)
    offset += UNKNOWN_TECHNIQUE_BUCKETS

    # 4. Binary recent tactics (7 dims)
    norm_recent_tactics = {
        t
        for raw in recent_tactics
        for t in parse_tactics(raw)
    }
    for i, tactic in enumerate(SUPPORTED_TACTICS):
        if tactic in norm_recent_tactics:
            vec[offset + i] = 1.0
    offset += len(SUPPORTED_TACTICS)

    # 5. Normalized diversity, recency, and frequency features (4 dims)
    recent_unique_techs = {
        normalize_technique_id(t)
        for t in recent_techniques
        if normalize_technique_id(t)
    }
    vec[offset] = float(min(1.0, len(norm_tactics) / float(len(SUPPORTED_TACTICS))))
    vec[offset + 1] = _norm_log1p(float(total_tech_occurrences), _TOTAL_OCCURRENCE_CAP)
    vec[offset + 2] = float(min(1.0, len(recent_unique_techs) / float(RECENT_WINDOW_SIZE)))
    vec[offset + 3] = _norm_log1p(float(max_tech_freq), _MAX_FREQ_CAP)

    return vec


def extract_mitre_stats_from_mappings(
    mappings: Iterable[Tuple[Optional[str], Optional[str]]],
    *,
    recent_window: int = RECENT_WINDOW_SIZE,
) -> Dict[str, object]:
    """Aggregates chronological (technique_id, tactic) tuples into SessionState ATT&CK fields."""
    observed_techs: List[str] = []
    observed_tech_set = set()
    observed_tactics: List[str] = []
    observed_tactic_set = set()
    tech_counts: Dict[str, int] = {}
    tactic_counts: Dict[str, int] = {}
    tech_history: List[str] = []
    tactic_history: List[str] = []

    for raw_tid, raw_tactic in mappings:
        tid = normalize_technique_id(raw_tid)
        if tid:
            if tid not in observed_tech_set:
                observed_tech_set.add(tid)
                observed_techs.append(tid)
            tech_counts[tid] = tech_counts.get(tid, 0) + 1
            tech_history.append(tid)

        for tactic in parse_tactics(raw_tactic):
            if tactic not in observed_tactic_set:
                observed_tactic_set.add(tactic)
                observed_tactics.append(tactic)
            tactic_counts[tactic] = tactic_counts.get(tactic, 0) + 1
            tactic_history.append(tactic)

    # Deduplicated recent window preserving most-recent ordering
    recent_techs: List[str] = []
    for tid in reversed(tech_history):
        if tid not in recent_techs:
            recent_techs.append(tid)
        if len(recent_techs) >= recent_window:
            break
    recent_techs.reverse()

    recent_tactics: List[str] = []
    for tactic in reversed(tactic_history):
        if tactic not in recent_tactics:
            recent_tactics.append(tactic)
        if len(recent_tactics) >= recent_window:
            break
    recent_tactics.reverse()

    return {
        "observed_techniques": observed_techs,
        "observed_tactics": observed_tactics,
        "technique_counts": tech_counts,
        "tactic_counts": tactic_counts,
        "recent_techniques": recent_techs,
        "recent_tactics": recent_tactics,
    }
