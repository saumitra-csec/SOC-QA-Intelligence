"""
Dynamic Schema-Agnostic Matching, Forensic Artefact Extraction, and Playbook Auto-Routing.

Provides a transparent, offline-first, deterministic + semantic matching engine:
  - Tier 1: Exact playbook_step_id match (confidence 1.00)
  - Tier 2: Cross-playbook institutional equivalence map (confidence 0.98)
  - Tier 3: Case-insensitive exact step name / permitted alternative match (confidence 0.95)
  - Tier 4: Punctuation/whitespace-normalized exact match (confidence 0.92) [dynamic mode]
  - Tier 5: SOC synonym-expanded TF-IDF cosine + token-set fuzzy match [dynamic mode]
      * >= auto_threshold (0.78): auto-matched (dynamic_semantic)
      * review_threshold..auto_threshold (0.62..0.78): flagged for human review (dynamic_borderline_review)
      * < review_threshold: unmapped (additional_activity)

Also provides deterministic forensic artefact extraction (IPs, hashes, domains, emails,
MITRE ATT&CK IDs, CVEs, SIEM/ticket references) and TF-IDF incident-type auto-classification.
"""

from __future__ import annotations

import difflib
import math
import re
from collections import Counter
from typing import Any, Dict, List, Optional, Tuple

# ---------------------------------------------------------------------------
# 1. Text Normalization & Curated SOC Action Synonym Clusters
# ---------------------------------------------------------------------------

_PUNCT_RE = re.compile(r"[^a-z0-9\s]+")
_WS_RE = re.compile(r"\s+")

_STOP_WORDS = {
    "a", "an", "the", "of", "to", "for", "in", "on", "at", "by", "with",
    "and", "or", "from", "into", "is", "are", "was", "were", "be", "as",
}

# Each cluster maps domain-equivalent SOC verbs/nouns to a canonical stem token.
SOC_SYNONYM_CLUSTERS: List[Tuple[str, Tuple[str, ...]]] = [
    ("contain", ("contain", "containment", "isolate", "isolation", "quarantine", "quarantined", "network_isolate", "disconnect")),
    ("block", ("block", "blocked", "blocking", "blacklist", "denylist", "sinkhole", "drop", "ban", "revoke_access")),
    ("triage", ("triage", "triaged", "validate", "validation", "verify", "verified", "confirm", "assess", "initial_review")),
    ("escalate", ("escalate", "escalation", "handoff", "handover", "tier2", "tier_2", "l2", "ir_team", "incident_commander")),
    ("hunt", ("hunt", "hunting", "pivot", "scope", "scoping", "sweep", "search", "correlate", "correlation")),
    ("reset", ("reset", "revoke", "revoked", "disable", "disabled", "invalidate", "rotate", "force_logout", "kill_session")),
    ("close", ("close", "closure", "resolve", "resolved", "disposition", "document", "documented", "wrap_up", "complete")),
    ("collect", ("collect", "collection", "acquire", "preserve", "preservation", "capture", "dump", "extract", "gather")),
    ("analyze", ("analyze", "analyse", "analysis", "inspect", "inspection", "investigate", "investigation", "examine", "detonate", "sandbox")),
    ("alert", ("alert", "detection", "event", "incident", "trigger", "notification", "sighting")),
    ("host", ("host", "endpoint", "workstation", "machine", "device", "server", "asset", "node")),
    ("email", ("email", "mail", "message", "phish", "phishing", "header", "headers", "sender", "mailbox")),
    ("account", ("account", "user", "identity", "credential", "credentials", "login", "logon", "auth", "authentication")),
    ("malware", ("malware", "binary", "payload", "executable", "process", "hash", "trojan", "ransomware", "script")),
    ("network", ("network", "traffic", "flow", "dns", "proxy", "firewall", "c2", "beacon", "exfiltration", "ip", "domain")),
    ("notify", ("notify", "notification", "inform", "communicate", "stakeholder", "report", "brief")),
    ("remediate", ("remediate", "remediation", "eradicate", "eradication", "clean", "purge", "remove", "delete", "patch", "recover")),
]

_SYNONYM_LOOKUP: Dict[str, str] = {}
for _canon, _terms in SOC_SYNONYM_CLUSTERS:
    for _t in _terms:
        _SYNONYM_LOOKUP[_t] = _canon


def normalize_action_text(text: str) -> str:
    """Lowercase, strip punctuation/underscores, and collapse whitespace."""
    if not text:
        return ""
    cleaned = text.lower().replace("_", " ").replace("-", " ")
    cleaned = _PUNCT_RE.sub(" ", cleaned)
    return _WS_RE.sub(" ", cleaned).strip()


def tokenize_with_synonyms(text: str) -> List[str]:
    """Tokenize normalized text, drop stop words, and expand SOC synonyms to canonical stems."""
    norm = normalize_action_text(text)
    if not norm:
        return []
    tokens: List[str] = []
    for tok in norm.split():
        if tok in _STOP_WORDS or len(tok) <= 1:
            continue
        tokens.append(_SYNONYM_LOOKUP.get(tok, tok))
    return tokens


def _cosine_tf(tokens_a: List[str], tokens_b: List[str], idf: Optional[Dict[str, float]] = None) -> float:
    if not tokens_a or not tokens_b:
        return 0.0
    ca = Counter(tokens_a)
    cb = Counter(tokens_b)
    all_keys = set(ca.keys()) | set(cb.keys())
    dot = 0.0
    na = 0.0
    nb = 0.0
    for k in all_keys:
        w = idf.get(k, 1.0) if idf else 1.0
        va = ca.get(k, 0.0) * w
        vb = cb.get(k, 0.0) * w
        dot += va * vb
        na += va * va
        nb += vb * vb
    if na <= 0.0 or nb <= 0.0:
        return 0.0
    return dot / (math.sqrt(na) * math.sqrt(nb))


def compute_semantic_similarity(text_a: str, text_b: str, idf: Optional[Dict[str, float]] = None) -> float:
    """
    Computes a calibrated [0.0, 1.0] similarity combining:
      - 0.50 * SOC-synonym-expanded TF-IDF cosine similarity
      - 0.25 * Token-set Jaccard overlap
      - 0.25 * Normalized character sequence ratio (difflib)
    """
    norm_a = normalize_action_text(text_a)
    norm_b = normalize_action_text(text_b)
    if not norm_a or not norm_b:
        return 0.0
    if norm_a == norm_b:
        return 1.0

    toks_a = tokenize_with_synonyms(norm_a)
    toks_b = tokenize_with_synonyms(norm_b)
    cos = _cosine_tf(toks_a, toks_b, idf=idf)

    set_a, set_b = set(toks_a), set(toks_b)
    jaccard = (len(set_a & set_b) / len(set_a | set_b)) if (set_a and set_b) else 0.0
    seq_ratio = difflib.SequenceMatcher(None, norm_a, norm_b).ratio()

    # Boost slightly if canonical SOC tokens are an exact subset (e.g. "isolate host" vs "isolate affected host endpoint")
    subset_bonus = 0.0
    if set_a and set_b:
        smaller, larger = (set_a, set_b) if len(set_a) <= len(set_b) else (set_b, set_a)
        if len(smaller) >= 2 and smaller.issubset(larger):
            subset_bonus = 0.12

    score = min(1.0, (0.50 * cos) + (0.25 * jaccard) + (0.25 * seq_ratio) + subset_bonus)
    return round(score, 4)


def build_step_idf(expected_steps: List[Dict[str, Any]]) -> Dict[str, float]:
    """Builds inverse document frequency weights across a playbook's steps."""
    df: Counter = Counter()
    n_docs = max(len(expected_steps), 1)
    for s in expected_steps:
        combined = f"{s.get('step_name', '')} {s.get('description', '')}"
        for tok in set(tokenize_with_synonyms(combined)):
            df[tok] += 1
    return {tok: math.log((n_docs + 1.0) / (cnt + 1.0)) + 1.0 for tok, cnt in df.items()}


def match_activity_to_playbook_step(
    sid: Optional[str],
    activity: str,
    expected_steps: List[Dict[str, Any]],
    all_valid_ids: set,
    equiv_map: Dict[str, List[str]],
    step_name_to_id: Dict[str, str],
    alt_to_step_id: Dict[str, str],
    matching_mode: str = "strict",
    auto_threshold: float = 0.78,
    review_threshold: float = 0.62,
    idf: Optional[Dict[str, float]] = None,
) -> Dict[str, Any]:
    """
    Resolves a single observed analyst activity to one or more playbook step IDs
    using a transparent tiered cascade and returns match provenance metadata.
    """
    act_raw = (activity or "").strip()
    act_low = act_raw.lower()

    # Tier 1: Exact playbook_step_id
    if sid and sid in all_valid_ids:
        return {
            "resolved_step_ids": [sid],
            "match_method": "exact_id",
            "confidence": 1.0,
            "needs_human_review": False,
            "candidate_step_id": sid,
        }

    # Tier 2: Cross-playbook institutional equivalence dictionary
    if sid and sid in equiv_map:
        return {
            "resolved_step_ids": list(equiv_map[sid]),
            "match_method": "cross_playbook_equiv",
            "confidence": 0.98,
            "needs_human_review": False,
            "candidate_step_id": equiv_map[sid][0] if equiv_map[sid] else None,
        }

    # Tier 3: Case-insensitive exact step name or permitted alternative
    if act_low in step_name_to_id:
        matched_id = step_name_to_id[act_low]
        return {
            "resolved_step_ids": [matched_id],
            "match_method": "exact_name",
            "confidence": 0.95,
            "needs_human_review": False,
            "candidate_step_id": matched_id,
        }
    if act_low in alt_to_step_id:
        matched_id = alt_to_step_id[act_low]
        return {
            "resolved_step_ids": [matched_id],
            "match_method": "exact_alternative",
            "confidence": 0.95,
            "needs_human_review": False,
            "candidate_step_id": matched_id,
        }

    # In strict mode, stop here (exact legacy behavior)
    if (matching_mode or "strict").lower() != "dynamic":
        return {
            "resolved_step_ids": [sid or act_raw or "UNMAPPED"],
            "match_method": "unmapped",
            "confidence": 0.0,
            "needs_human_review": False,
            "candidate_step_id": None,
        }

    # Tier 4 (Dynamic): Punctuation/whitespace-normalized exact match
    act_norm = normalize_action_text(act_raw)
    if act_norm:
        for s in expected_steps:
            if normalize_action_text(s.get("step_name", "")) == act_norm:
                return {
                    "resolved_step_ids": [s["step_id"]],
                    "match_method": "normalized_text",
                    "confidence": 0.92,
                    "needs_human_review": False,
                    "candidate_step_id": s["step_id"],
                }
            for alt in s.get("_alts_list", []):
                if normalize_action_text(alt) == act_norm:
                    return {
                        "resolved_step_ids": [s["step_id"]],
                        "match_method": "normalized_alternative",
                        "confidence": 0.91,
                        "needs_human_review": False,
                        "candidate_step_id": s["step_id"],
                    }

    # Tier 5 (Dynamic): SOC Synonym + TF-IDF Cosine + Fuzzy Token-Set Similarity
    best_sid = None
    best_score = 0.0
    best_step_name = ""
    if act_norm:
        for s in expected_steps:
            candidates = [s.get("step_name", "")] + list(s.get("_alts_list", []))
            desc = s.get("description", "")
            if desc:
                candidates.append(f"{s.get('step_name', '')} {desc[:120]}")
            for cand in candidates:
                if not cand:
                    continue
                sc = compute_semantic_similarity(act_raw, cand, idf=idf)
                if sc > best_score:
                    best_score = sc
                    best_sid = s["step_id"]
                    best_step_name = s.get("step_name", "")

    if best_sid and best_score >= auto_threshold:
        return {
            "resolved_step_ids": [best_sid],
            "match_method": "dynamic_semantic",
            "confidence": best_score,
            "needs_human_review": False,
            "candidate_step_id": best_sid,
            "candidate_step_name": best_step_name,
        }

    if best_sid and best_score >= review_threshold:
        # Borderline match: do NOT silently auto-accept into conformance; route to human review queue
        return {
            "resolved_step_ids": [sid or act_raw or "UNMAPPED"],
            "match_method": "dynamic_borderline_review",
            "confidence": best_score,
            "needs_human_review": True,
            "candidate_step_id": best_sid,
            "candidate_step_name": best_step_name,
        }

    return {
        "resolved_step_ids": [sid or act_raw or "UNMAPPED"],
        "match_method": "unmapped",
        "confidence": best_score,
        "needs_human_review": False,
        "candidate_step_id": best_sid,
        "candidate_step_name": best_step_name,
    }


# ---------------------------------------------------------------------------
# 2. Deterministic Forensic Artefact Extraction & Dynamic Note Verification
# ---------------------------------------------------------------------------

_IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
_SHA256_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")
_SHA1_RE = re.compile(r"\b[a-fA-F0-9]{40}\b")
_MD5_RE = re.compile(r"\b[a-fA-F0-9]{32}\b")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_URL_RE = re.compile(r"\bhttps?://[^\s<>\"']+", re.IGNORECASE)
_DOMAIN_RE = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|io|gov|edu|co|ru|cn|xyz|top|info|biz|uk|in|de|fr)\b", re.IGNORECASE)
_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
_MITRE_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
_TICKET_EVD_RE = re.compile(r"\b(?:EVD|EVT|SIEM|EDR|KQL|SPL|INC|CASE|TKT|ALRT|SOC|PCAP|MEM)-[A-Z0-9_-]{2,24}\b", re.IGNORECASE)
_STUB_NOTES = {"unverified stub", "done", "ok", "checked", "completed", "undocumented", "none", "n/a", "na"}


def extract_forensic_artefacts(text: str) -> Dict[str, List[str]]:
    """Extracts concrete forensic indicators from analyst notes or evidence references."""
    if not text:
        return {}
    found: Dict[str, List[str]] = {}

    def _add(key: str, matches: List[str]) -> None:
        uniq = sorted(set(m.strip() for m in matches if m and m.strip()))
        if uniq:
            found[key] = uniq

    _add("ip_addresses", _IPV4_RE.findall(text))
    sha256s = _SHA256_RE.findall(text)
    _add("sha256_hashes", sha256s)
    rem = _SHA256_RE.sub("", text)
    sha1s = _SHA1_RE.findall(rem)
    _add("sha1_hashes", sha1s)
    rem = _SHA1_RE.sub("", rem)
    _add("md5_hashes", _MD5_RE.findall(rem))
    _add("emails", _EMAIL_RE.findall(text))
    _add("urls", _URL_RE.findall(text))
    # Domains excluding already captured emails
    domains = [d for d in _DOMAIN_RE.findall(text) if not any(d in e for e in found.get("emails", []))]
    _add("domains", domains)
    _add("cve_ids", [m.upper() for m in _CVE_RE.findall(text)])
    _add("mitre_techniques", _MITRE_RE.findall(text))
    _add("evidence_or_ticket_ids", _TICKET_EVD_RE.findall(text))
    return found


def evaluate_note_substantiveness(
    note: str,
    evidence_ref: str,
    step_name: str = "",
    step_description: str = "",
    mode: str = "strict",
) -> Dict[str, Any]:
    """
    Evaluates analyst note quality.
    - Strict mode: legacy rule (has evidence_reference AND len(note) >= 16 AND not stub).
    - Dynamic mode: extracts concrete forensic artefacts + step-relevance overlap so
      concise evidence-backed notes (e.g. 'Blocked IP 198.51.100.42') pass while
      generic 20-char filler without artefacts or step relevance is flagged as weak.
    """
    clean_note = (note or "").strip()
    clean_evd = (evidence_ref or "").strip()
    combined = f"{clean_note} {clean_evd}".strip()
    artefacts = extract_forensic_artefacts(combined)
    artefact_count = sum(len(v) for v in artefacts.values())
    is_stub = (not clean_note) or (clean_note.lower() in _STUB_NOTES)

    if (mode or "strict").lower() != "dynamic":
        is_substantive = bool(clean_evd) and len(clean_note) >= 16 and not is_stub
        return {
            "is_substantive": is_substantive,
            "verdict": "satisfied" if is_substantive else ("missing" if not clean_note else "insufficient"),
            "artefacts": artefacts,
            "artefact_count": artefact_count,
            "step_relevance": None,
        }

    # Dynamic mode evaluation
    step_context = f"{step_name} {step_description}".strip()
    step_relevance = compute_semantic_similarity(clean_note, step_context) if (clean_note and step_context) else 0.0

    if is_stub and artefact_count == 0:
        verdict = "missing" if not clean_note else "insufficient"
        is_substantive = False
    elif artefact_count >= 1 and (len(clean_note) >= 8 or bool(clean_evd)):
        # Concrete forensic indicator present alongside an action note
        verdict = "satisfied"
        is_substantive = True
    elif bool(clean_evd) and len(clean_note) >= 16 and step_relevance >= 0.15:
        verdict = "satisfied"
        is_substantive = True
    elif len(clean_note) >= 24 and step_relevance >= 0.25:
        verdict = "partial"
        is_substantive = True
    else:
        verdict = "insufficient"
        is_substantive = False

    return {
        "is_substantive": is_substantive,
        "verdict": verdict,
        "artefacts": artefacts,
        "artefact_count": artefact_count,
        "step_relevance": step_relevance,
    }


# ---------------------------------------------------------------------------
# 3. Dynamic Incident Category / Playbook Auto-Routing
# ---------------------------------------------------------------------------

SHORTHAND_PLAYBOOK_PREFIX_MAP: Dict[str, str] = {
    "PB-PHISH": "phishing",
    "PB-PWSPRAY": "password_spraying",
    "PB-PSH": "suspicious_powershell",
    "PB-MAL": "malware",
    "PB-RANSOM": "ransomware",
    "PB-PRIV": "privilege_escalation",
    "PB-CRED": "credential_access",
    "PB-EXFIL": "data_exfiltration",
    "PB-LAT": "lateral_movement",
    "PB-C2": "command_and_control",
    "PB-BEC": "business_email_compromise",
    "PB-CLOUD": "cloud_iam_abuse",
    "PB-DDOS": "ddos_attack",
    "PB-SQLI": "sql_injection",
    "PB-INS": "insider_threat",
    "PB-CRYP": "cryptojacking",
    "PB-KERB": "kerberoasting",
    "PB-K8S": "container_escape",
    "PB-SUP": "supply_chain_compromise",
}


def classify_incident_category(
    hint_text: str,
    available_categories: List[str],
    playbook_id_hint: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Auto-routes a non-standard attack label, shorthand playbook ID, or free-text
    activity summary to the closest canonical attack category in the 319-category catalog.
    """
    if not available_categories:
        return {"incident_category": "unknown", "confidence": 0.0, "method": "none"}

    # 1. Exact category match
    norm_hint = normalize_action_text(hint_text).replace(" ", "_")
    if norm_hint in available_categories:
        return {"incident_category": norm_hint, "confidence": 1.0, "method": "exact_category"}

    # 2. Shorthand playbook ID prefix match (e.g., PB-MAL-001 -> malware_execution)
    if playbook_id_hint:
        pb_up = playbook_id_hint.strip().upper()
        for prefix, cat in SHORTHAND_PLAYBOOK_PREFIX_MAP.items():
            if pb_up.startswith(prefix):
                if cat in available_categories:
                    return {"incident_category": cat, "confidence": 0.94, "method": "shorthand_playbook_prefix"}
                # Fallback to closest category containing the prefix target
                for ac in available_categories:
                    if cat in ac or ac in cat:
                        return {"incident_category": ac, "confidence": 0.88, "method": "shorthand_playbook_fuzzy"}

    # 3. Semantic similarity across all available categories
    best_cat = available_categories[0]
    best_score = 0.0
    query = f"{hint_text or ''} {playbook_id_hint or ''}".strip()
    for cat in available_categories:
        sc = compute_semantic_similarity(query, cat.replace("_", " "))
        if sc > best_score:
            best_score = sc
            best_cat = cat

    return {
        "incident_category": best_cat,
        "confidence": best_score,
        "method": "semantic_category_match" if best_score >= 0.35 else "low_confidence_fallback",
    }
