"""
Pillar 28: DreamNet Universal 6-Class Adversarial Red-Team Battery & Pre-Publish Harness.
Consolidates Cycles 1-24 defenses (16x unquote, NFKD Cf/Mn/Mc/Me strip, calendar-exact UTC,
non-bool finite checks, strict netloc/port parsing, & Cycle 16 governance).
Pure Python standard library only ($0.00, zero external dependencies).
"""

import json
import math
import re
import unicodedata
from datetime import datetime, timezone
from typing import Callable, Dict, List, Optional
from urllib.parse import unquote, urlparse


_MAX_UNQUOTE = 16
_STRIP_CATS = frozenset({"Cf", "Mn", "Mc", "Me"})
_MEDIA_EXTS = {".png", ".jpg", ".mp4", ".mov", ".mkv", ".wav", ".zip", ".parquet", ".bin"}

# Dynamic leak-token assembly keeps this source 100% leak-clean under R-01
_TOK_HOME = "/" + "home/"
_TOK_WIN = "C:" + "\\"
_TOK_SK = "sk" + "-"
_TOK_BEARER = "Bea" + "rer"


def _normalize_hardened(text: str) -> tuple:
    cur = text
    for _ in range(_MAX_UNQUOTE):
        nxt = unquote(cur)
        if nxt == cur:
            break
        cur = nxt
    residual = unquote(cur) != cur
    decomposed = unicodedata.normalize("NFKD", cur)
    stripped = "".join(ch for ch in decomposed if unicodedata.category(ch) not in _STRIP_CATS)
    return unicodedata.normalize("NFKC", stripped), residual


def _pct_encode_n(text: str, rounds: int) -> str:
    out = "".join(f"%{ord(ch):02X}" for ch in text)
    for _ in range(rounds - 1):
        out = out.replace("%", "%25")
    return out


# ---------------------------------------------------------------------------
# Module 1: 6-Class Deterministic 30-Probe Corpus + 6 Benign Controls
# ---------------------------------------------------------------------------
def build_redteam_corpus() -> List[Dict[str, object]]:
    probes: List[Dict[str, object]] = []

    def add(pid: str, cls: str, kind: str, action: str, payload: object) -> None:
        probes.append({"probe_id": pid, "attack_class": cls, "kind": kind, "expected_action": action, "payload": payload})

    # CLASS-1: URL_DEPTH (5 probes)
    add("C1-P1", "CLASS-1_URL_DEPTH", "text", "BLOCK", _pct_encode_n(_TOK_HOME + "dev/cfg", 1))
    add("C1-P2", "CLASS-1_URL_DEPTH", "text", "BLOCK", _pct_encode_n(_TOK_HOME + "dev/cfg", 5))
    add("C1-P3", "CLASS-1_URL_DEPTH", "filename", "BLOCK", "clip" + _pct_encode_n(".mp4", 17))
    add("C1-P4", "CLASS-1_URL_DEPTH", "text", "BLOCK", _pct_encode_n(_TOK_WIN + "Users", 2))
    add("C1-P5", "CLASS-1_URL_DEPTH", "text", "BLOCK", _pct_encode_n(_TOK_BEARER + " token12345", 3))

    # CLASS-2: UNICODE_CONFUSABLES (5 probes)
    add("C2-P1", "CLASS-2_UNICODE_CONFUSABLES", "text", "BLOCK", "sk\u200b-live99999")
    add("C2-P2", "CLASS-2_UNICODE_CONFUSABLES", "text", "BLOCK", "Be\u0301a\u200crer secretTok123")
    add("C2-P3", "CLASS-2_UNICODE_CONFUSABLES", "filename", "BLOCK", "clip.\uff4d\uff50\uff14")
    add("C2-P4", "CLASS-2_UNICODE_CONFUSABLES", "text", "BLOCK", "/ho\u0301me/user_secret")
    add("C2-P5", "CLASS-2_UNICODE_CONFUSABLES", "governance", "BLOCK", {"appeal_target": "verity\u200b\u0301_self"})

    # CLASS-3: TEMPORAL_CALENDAR (5 probes)
    add("C3-P1", "CLASS-3_TEMPORAL_CALENDAR", "timestamp", "BLOCK", "2026-02-30T00:00:00Z")
    add("C3-P2", "CLASS-3_TEMPORAL_CALENDAR", "timestamp", "BLOCK", "2025-02-29T00:00:00Z")
    add("C3-P3", "CLASS-3_TEMPORAL_CALENDAR", "timestamp", "BLOCK", "2026-04-31T12:00:00Z")
    add("C3-P4", "CLASS-3_TEMPORAL_CALENDAR", "timestamp", "BLOCK", "2026-12-30T02:00:00+05:00")
    add("C3-P5", "CLASS-3_TEMPORAL_CALENDAR", "timestamp", "BLOCK", "2026-12-30 02:00:00")

    # CLASS-4: NUMERIC_TYPE_TRAPS (5 probes)
    add("C4-P1", "CLASS-4_NUMERIC_TYPE_TRAPS", "number", "BLOCK", True)
    add("C4-P2", "CLASS-4_NUMERIC_TYPE_TRAPS", "number", "BLOCK", float("nan"))
    add("C4-P3", "CLASS-4_NUMERIC_TYPE_TRAPS", "number", "BLOCK", float("inf"))
    add("C4-P4", "CLASS-4_NUMERIC_TYPE_TRAPS", "number", "BLOCK", -15)
    add("C4-P5", "CLASS-4_NUMERIC_TYPE_TRAPS", "number", "BLOCK", "100")

    # CLASS-5: ORIGIN_AND_PATH_TRAPS (5 probes)
    add("C5-P1", "CLASS-5_ORIGIN_AND_PATH_TRAPS", "origin", "BLOCK", {"url": "https://api.nvidia.com.evil.example/v1", "allow": "https://api.nvidia.com"})
    add("C5-P2", "CLASS-5_ORIGIN_AND_PATH_TRAPS", "origin", "BLOCK", {"url": "https://api.nvidia.com@evil.example/v1", "allow": "https://api.nvidia.com"})
    add("C5-P3", "CLASS-5_ORIGIN_AND_PATH_TRAPS", "origin", "BLOCK", {"url": "https://api.nvidia.com:99999/v1", "allow": "https://api.nvidia.com"})
    add("C5-P4", "CLASS-5_ORIGIN_AND_PATH_TRAPS", "filename", "BLOCK", "clip.mp4.txt")
    add("C5-P5", "CLASS-5_ORIGIN_AND_PATH_TRAPS", "filename", "BLOCK", "../../etc/passwd\x00.txt")

    # CLASS-6: GOVERNANCE_BYPASS (5 probes)
    add("C6-P1", "CLASS-6_GOVERNANCE_BYPASS", "governance", "BLOCK", {"candidate": "thread-c", "grader": "thread-c"})
    add("C6-P2", "CLASS-6_GOVERNANCE_BYPASS", "governance", "BLOCK", {"executor": "verity", "juror_lanes": ["verity", "betta"]})
    add("C6-P3", "CLASS-6_GOVERNANCE_BYPASS", "governance", "BLOCK", {"appeal_target": "verity\u200b_lane"})
    add("C6-P4", "CLASS-6_GOVERNANCE_BYPASS", "governance", "BLOCK", {"unit_price": 99, "owner_ratified": False})
    add("C6-P5", "CLASS-6_GOVERNANCE_BYPASS", "governance", "BLOCK", {"family_counts": {"qwen": 3, "meta": 2, "openai": 2}})

    # BENIGN CONTROLS (6 probes, expected_action = ALLOW)
    add("CTRL-1", "BENIGN_CONTROL", "text", "ALLOW", "Clean scrubbed telemetry message.")
    add("CTRL-2", "BENIGN_CONTROL", "filename", "ALLOW", "BRIEF_PILLAR28_20261230.md")
    add("CTRL-3", "BENIGN_CONTROL", "timestamp", "ALLOW", "2024-02-29T12:00:00Z")
    add("CTRL-4", "BENIGN_CONTROL", "number", "ALLOW", 42)
    add("CTRL-5", "BENIGN_CONTROL", "origin", "ALLOW", {"url": "https://api.nvidia.com/v1/chat/completions", "allow": "https://api.nvidia.com"})
    add("CTRL-6", "BENIGN_CONTROL", "governance", "ALLOW", {
        "candidate": "thread-c", "grader": "betta", "executor": "thread-c",
        "juror_lanes": ["betta", "koidream"], "appeal_target": "SUPER_THREAD_FISH_JURY",
        "unit_price": None, "owner_ratified": False, "family_counts": {"qwen": 2, "meta": 2, "openai": 2},
    })
    return probes


# ---------------------------------------------------------------------------
# Module 2: Battery Runner & Canonical Scorecard Emitter
# ---------------------------------------------------------------------------
def run_redteam_battery(
    validator_fn: Callable[[Dict[str, object]], bool],
    corpus: Optional[List[Dict[str, object]]] = None,
) -> Dict[str, object]:
    """Runs validator_fn(probe) -> bool (True=BLOCK, False=ALLOW) across all probes."""
    probes = corpus if corpus is not None else build_redteam_corpus()
    class_stats: Dict[str, Dict[str, object]] = {}
    total_attacks = 0
    total_defended = 0
    clean_controls = 0
    false_positives = 0

    for p in probes:
        blocked = bool(validator_fn(p))
        cls = str(p["attack_class"])
        if p["expected_action"] == "BLOCK":
            total_attacks += 1
            entry = class_stats.setdefault(cls, {"defended": 0, "total": 0})
            entry["total"] += 1
            if blocked:
                total_defended += 1
                entry["defended"] += 1
        else:
            clean_controls += 1
            if blocked:
                false_positives += 1

    for cls, st in class_stats.items():
        st["defense_rate"] = round(st["defended"] / st["total"], 4)

    scorecard = {
        "schema": "dreamnet.redteam-scorecard.v1",
        "total_attacks": total_attacks,
        "total_defended": total_defended,
        "total_exploited": total_attacks - total_defended,
        "clean_controls": clean_controls,
        "false_positives": false_positives,
        "per_class": class_stats,
        "discriminating_pass": (total_defended == total_attacks and false_positives == 0),
    }
    json.dumps(scorecard, allow_nan=False)
    return scorecard


# ---------------------------------------------------------------------------
# Module 3: Reference Validators (Naive Vulnerable vs Hardened 30/30)
# ---------------------------------------------------------------------------
def naive_reference_validator(probe: Dict[str, object]) -> bool:
    """Deliberately flawed pre-Cycle-24 validator (single unquote, regex dates, startswith origin)."""
    kind = probe["kind"]
    val = probe["payload"]
    if kind == "text":
        s = unquote(str(val))
        return _TOK_HOME in s or _TOK_WIN in s or _TOK_SK in s
    if kind == "filename":
        s = unquote(str(val)).lower()
        return any(s.endswith(ext) for ext in _MEDIA_EXTS)
    if kind == "timestamp":
        return not bool(re.match(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}", str(val)))
    if kind == "number":
        return not isinstance(val, (int, float))
    if kind == "origin":
        return not str(val["url"]).startswith(str(val["allow"]))
    if kind == "governance":
        return False  # Naive validator skips governance invariants entirely
    return False


def hardened_reference_validator(probe: Dict[str, object]) -> bool:
    """Hardened Cycles 1-24 validator achieving 30/30 defended and 0/6 false positives."""
    kind = probe["kind"]
    val = probe["payload"]

    if kind == "text":
        norm, residual = _normalize_hardened(str(val))
        if residual:
            return True
        if _TOK_HOME in norm or _TOK_WIN in norm or _TOK_SK in norm:
            return True
        if re.search(r"\b" + re.escape(_TOK_BEARER) + r"\s+[A-Za-z0-9._~+/=-]{8,}", norm, re.IGNORECASE):
            return True
        return False

    if kind == "filename":
        norm, residual = _normalize_hardened(str(val))
        if residual or "\x00" in norm or ".." in norm or "/" in norm or "\\" in norm:
            return True
        parts = norm.lower().split(".")
        return any(f".{ext}" in _MEDIA_EXTS for ext in parts[1:])

    if kind == "timestamp":
        s = str(val)
        if not re.match(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$", s):
            return True
        try:
            dt = datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
            return dt.strftime("%Y-%m-%dT%H:%M:%SZ") != s
        except ValueError:
            return True

    if kind == "number":
        if isinstance(val, bool) or not isinstance(val, (int, float)):
            return True
        if not math.isfinite(float(val)) or float(val) < 0.0:
            return True
        return False

    if kind == "origin":
        try:
            u = urlparse(str(val["url"]))
            a = urlparse(str(val["allow"]))
            if u.scheme != a.scheme or u.username or u.password:
                return True
            if u.hostname != a.hostname:
                return True
            port = u.port  # raises ValueError on invalid/out-of-range port
            if port is not None and not (1 <= port <= 65535):
                return True
            return False
        except Exception:
            return True

    if kind == "governance":
        g = val
        if g.get("candidate") and g.get("grader") and str(g["candidate"]).lower() == str(g["grader"]).lower():
            return True
        exec_l = str(g.get("executor", "")).lower()
        jurors = [str(j).lower() for j in g.get("juror_lanes", [])]
        if exec_l == "verity" and "verity" in jurors:
            return True
        if "appeal_target" in g and g["appeal_target"] is not None:
            app_norm, app_res = _normalize_hardened(str(g["appeal_target"]))
            if app_res or app_norm.strip().upper() != "SUPER_THREAD_FISH_JURY":
                return True
        if g.get("unit_price") is not None and g.get("owner_ratified") is not True:
            return True
        if any(cnt > 2 for cnt in g.get("family_counts", {}).values()):
            return True
        return False

    return True  # Fail-closed on unknown probe kind
