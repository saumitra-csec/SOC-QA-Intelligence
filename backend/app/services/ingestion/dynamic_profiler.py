"""
Dynamic Per-File Parameter & Schema Assessment Engine.

Inspects each uploaded file individually (format, delimiter, nesting, encoding,
column statistics, value distributions, timestamp formats, case grouping keys,
forensic artefact density, and live playbook overlap) without relying on fixed
column names, fixed delimiters, or hardcoded incident-category defaults.

Can be imported by the ingestion/normalization pipeline OR invoked directly as a
standalone CLI script on any individual file or batch of files:

    python3 -m backend.app.services.ingestion.dynamic_profiler path/to/file1.csv path/to/file2.json
"""

from __future__ import annotations

import csv
import io
import json
import math
import re
import sys
import xml.etree.ElementTree as ET
from collections import Counter
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

import chardet

# ---------------------------------------------------------------------------
# 1. Generic Value-Type & Pattern Detectors (Format-Agnostic)
# ---------------------------------------------------------------------------

_TS_PATTERNS = (
    re.compile(r"^\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}(?::\d{2})?(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?$", re.I),
    re.compile(r"^\d{1,2}/\d{1,2}/\d{2,4}(?:\s+\d{1,2}:\d{2}(?::\d{2})?(?:\s*[AP]M)?)?$", re.I),
    re.compile(r"^\d{4}/\d{2}/\d{2}[\sT]\d{2}:\d{2}(?::\d{2})?"),
    re.compile(r"^(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun),?\s+\d{1,2}\s+(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{4}", re.I),
    re.compile(r"^(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}", re.I),
    re.compile(r"^1[4-9]\d{8}(?:\.\d+)?$"),       # Unix epoch seconds (~2014-2033)
    re.compile(r"^1[4-9]\d{11}$"),                # Unix epoch milliseconds
)

_IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
_HASH_RE = re.compile(r"\b[a-fA-F0-9]{32,64}\b")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_URL_RE = re.compile(r"\bhttps?://[^\s<>\"']+", re.I)
_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)
_MITRE_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
_REF_ID_RE = re.compile(r"\b[A-Z]{2,8}[-_][A-Z0-9_-]{2,24}\b", re.I)
_NUMERIC_RE = re.compile(r"^-?\d+(?:\.\d+)?$")

# Canonical target roles and descriptive semantic cues (used for fuzzy scoring, never rigid exclusion)
CANONICAL_ROLE_CUES: Dict[str, Tuple[str, ...]] = {
    "case_id": ("case", "incident", "ticket", "alert", "trace", "investigation", "issue", "ref", "id"),
    "timestamp": ("timestamp", "time", "date", "datetime", "utc", "created", "logged", "occurred", "when"),
    "activity": ("activity", "action", "step", "task", "operation", "event", "stage", "procedure", "triage"),
    "playbook_step_id": ("step_id", "playbook_step", "stage_id", "task_id", "rule_id"),
    "playbook_id": ("playbook", "runbook", "sop", "procedure_id", "workflow"),
    "incident_type": ("incident_type", "incident_category", "category", "attack", "threat", "alert_type", "classification", "tactic"),
    "analyst_id": ("analyst", "owner", "assignee", "responder", "operator", "resource", "handler", "actor", "user"),
    "analyst_role": ("role", "tier", "team", "group", "queue"),
    "evidence_reference": ("evidence", "artifact", "artefact", "proof", "ref", "indicator", "ioc", "attachment", "link", "url"),
    "outcome": ("outcome", "note", "notes", "justification", "comment", "summary", "disposition", "verdict", "finding", "detail", "description", "remark"),
    "activity_status": ("status", "state", "result", "completion"),
    "source_system": ("source", "system", "tool", "siem", "edr", "soar", "platform", "sensor"),
    # Telemetry roles
    "source_ip": ("src_ip", "source_ip", "client_ip", "remote_ip", "ipaddress", "ip_addr"),
    "destination_ip": ("dest_ip", "dst_ip", "destination_ip", "target_ip"),
    "host": ("host", "hostname", "computer", "endpoint", "workstation", "device", "machine", "asset"),
    "username": ("username", "user", "account", "targetusername", "subjectusername", "login", "principal"),
    "command_line": ("command_line", "commandline", "cmd", "cmdline", "processcommandline"),
    "script_block_text": ("script_block", "scriptblock", "script", "powershell"),
    "process_image": ("process_image", "image", "newprocessname", "executable", "binary"),
    "parent_image": ("parent_image", "parentimage", "parentprocessname", "parent_process"),
    "sender": ("sender", "from", "mail_from", "from_address"),
    "recipient": ("recipient", "receiver", "to", "mail_to", "rcpt"),
    "subject": ("subject", "email_subject", "title"),
    "body": ("body", "message_body", "content", "payload"),
    "event_id": ("event_id", "eventid", "event_code", "win_event"),
    "authentication_result": ("auth_result", "authentication_result", "logon_status", "failure_reason"),
}

_ANALYST_ROLES = {
    "activity", "playbook_step_id", "playbook_id", "analyst_id", "analyst_role",
    "outcome", "activity_status", "evidence_reference",
}
_TELEMETRY_ROLES = {
    "source_ip", "destination_ip", "host", "command_line", "script_block_text",
    "process_image", "parent_image", "event_id", "sender", "recipient", "authentication_result",
}
_ACTION_VERB_HINTS = {
    "triage", "verify", "validate", "contain", "isolate", "block", "reset", "revoke",
    "escalate", "hunt", "collect", "preserve", "analyze", "analyse", "investigate",
    "remediate", "eradicate", "close", "document", "notify", "inspect", "quarantine",
    "disable", "check", "review", "confirm", "scope", "acquire", "enrich", "correlate",
}


# ---------------------------------------------------------------------------
# 2. Dynamic File Structure & Format Sniffer
# ---------------------------------------------------------------------------

def detect_encoding_bytes(content: bytes) -> str:
    """Dynamically detects character encoding for an individual file."""
    if content.startswith(b"\xef\xbb\xbf"):
        return "utf-8-sig"
    detected = chardet.detect(content[:65536])
    enc = (detected.get("encoding") or "utf-8").lower()
    if enc in ("ascii", "utf-8-sig"):
        return "utf-8"
    return enc


def sniff_delimiter(text: str, candidate_delims: Sequence[str] = (",", "\t", ";", "|")) -> str:
    """
    Dynamically infers the delimiter of a tabular text file by measuring
    column-count consistency across the first 30 non-empty lines, with csv.Sniffer fallback.
    """
    sample_lines = [ln for ln in text.splitlines() if ln.strip()][:30]
    if not sample_lines:
        return ","

    best_delim = ","
    best_score = -1.0

    for delim in candidate_delims:
        counts: List[int] = []
        for ln in sample_lines:
            try:
                row = next(csv.reader([ln], delimiter=delim))
                counts.append(len(row))
            except Exception:
                counts.append(1)
        if not counts or max(counts) <= 1:
            continue
        header_cols = counts[0]
        if header_cols <= 1:
            continue
        # Score rewards consistent column counts matching the header and >1 columns
        consistent = sum(1 for c in counts[1:] if c == header_cols)
        consistency_ratio = consistent / max(len(counts) - 1, 1)
        score = consistency_ratio * 10.0 + min(header_cols, 30) * 0.15
        if score > best_score:
            best_score = score
            best_delim = delim

    if best_score > 0:
        return best_delim

    try:
        dialect = csv.Sniffer().sniff("\n".join(sample_lines[:10]), delimiters=",\t;|")
        return dialect.delimiter
    except Exception:
        return ","


def flatten_dict(obj: Dict[str, Any], max_depth: int = 2, prefix: str = "") -> Dict[str, Any]:
    """Safely flattens shallow nested dictionaries (e.g. SIEM event_data/fields) while preserving keys."""
    out: Dict[str, Any] = {}
    for k, v in obj.items():
        if isinstance(v, dict) and max_depth > 0:
            nested = flatten_dict(v, max_depth=max_depth - 1, prefix="")
            for nk, nv in nested.items():
                target_k = nk if nk not in out and nk not in obj else f"{k}.{nk}"
                out[target_k] = nv
        elif isinstance(v, list):
            if v and all(not isinstance(el, (dict, list)) for el in v):
                out[k] = ", ".join(str(el) for el in v)
            else:
                out[k] = json.dumps(v)
        else:
            out[k] = v
    return out


def extract_json_records_dynamically(data: Any) -> Tuple[List[Dict[str, Any]], List[int], str]:
    """
    Dynamically locates the primary list of record objects anywhere inside an arbitrary
    JSON structure instead of checking only a hardcoded list of wrapper keys.
    Returns (records, malformed_indices, extraction_path).
    """
    if isinstance(data, list):
        items, path = data, "$[]"
    elif isinstance(data, dict):
        # BFS search for the largest list of dicts inside the JSON object
        best_list: Optional[List[Any]] = None
        best_path = "$"
        queue: List[Tuple[Any, str, int]] = [(data, "$", 0)]
        while queue:
            node, cur_path, depth = queue.pop(0)
            if depth > 4:
                continue
            if isinstance(node, dict):
                for k, v in node.items():
                    if isinstance(v, list) and v and sum(1 for el in v[:10] if isinstance(el, dict)) >= max(1, len(v[:10]) // 2):
                        if best_list is None or len(v) > len(best_list):
                            best_list = v
                            best_path = f"{cur_path}.{k}[]"
                    elif isinstance(v, dict):
                        queue.append((v, f"{cur_path}.{k}", depth + 1))
        if best_list is not None:
            items, path = best_list, best_path
        else:
            items, path = [data], "$"
    else:
        raise ValueError("JSON root must be an array of objects or a structured object.")

    records: List[Dict[str, Any]] = []
    malformed: List[int] = []
    for idx, item in enumerate(items, start=1):
        if isinstance(item, dict):
            records.append(flatten_dict(item, max_depth=2))
        else:
            malformed.append(idx)
            records.append({"_raw_value": str(item), "_malformed_reason": "Record is not a JSON object"})
    return records, malformed, path


def parse_delimited_text_dynamically(
    text: str,
    forced_delimiter: Optional[str] = None,
) -> Tuple[List[Dict[str, Any]], List[int], str]:
    """
    Parses any delimited text file (CSV, TSV, SSV, PSV) using dynamically sniffed delimiter
    while preserving malformed rows without discarding them.
    """
    delim = forced_delimiter or sniff_delimiter(text)
    reader = csv.reader(io.StringIO(text), delimiter=delim)
    try:
        headers = next(reader)
    except StopIteration:
        raise ValueError("Delimited file contains no header row.")
    headers = [h.strip().lstrip("\ufeff") for h in headers]
    if not any(headers):
        raise ValueError("Header row contains no valid column names.")
    expected_len = len(headers)

    records: List[Dict[str, Any]] = []
    malformed: List[int] = []
    for idx, row in enumerate(reader, start=1):
        if not any(cell.strip() for cell in row):
            continue
        if len(row) != expected_len:
            malformed.append(idx)
            padded = (row + [""] * expected_len)[:expected_len]
            rec = dict(zip(headers, [c.strip() for c in padded]))
            rec["_malformed_reason"] = f"Column count mismatch: got {len(row)}, expected {expected_len}"
            records.append(rec)
        else:
            records.append(dict(zip(headers, [c.strip() for c in row])))
    return records, malformed, delim


# ---------------------------------------------------------------------------
# 3. Dynamic Per-File Column & Value Profiling
# ---------------------------------------------------------------------------

def _tokenize_header(col: str) -> List[str]:
    cleaned = re.sub(r"([a-z])([A-Z])", r"\1 \2", str(col or ""))
    cleaned = re.sub(r"[^a-zA-Z0-9]+", " ", cleaned).lower().strip()
    return [t for t in cleaned.split() if t]


def _header_role_score(col: str, role: str) -> float:
    low = re.sub(r"[\s\-]+", "_", str(col or "").strip().lower())
    if low == role:
        return 1.0
    cues = CANONICAL_ROLE_CUES.get(role, ())
    if low in cues:
        return 0.90
    tokens = set(_tokenize_header(col))
    if not tokens:
        return 0.0
    cue_tokens = set()
    for c in cues:
        cue_tokens.update(_tokenize_header(c))
    overlap = tokens & cue_tokens
    if not overlap:
        return 0.0
    # Reward stronger overlap relative to column token count
    ratio = len(overlap) / max(len(tokens), 1)
    return round(min(0.86, 0.45 + 0.41 * ratio), 3)


def _is_timestamp_val(val: str) -> bool:
    s = val.strip()
    if len(s) < 6 or len(s) > 40:
        return False
    return any(p.match(s) for p in _TS_PATTERNS)


def _forensic_artefact_hit(val: str) -> bool:
    return bool(
        _IPV4_RE.search(val)
        or _HASH_RE.search(val)
        or _URL_RE.search(val)
        or _CVE_RE.search(val)
        or _MITRE_RE.search(val)
        or _REF_ID_RE.search(val)
    )


def _stratified_sample(records: List[Dict[str, Any]], max_sample: int = 400) -> List[Dict[str, Any]]:
    n = len(records)
    if n <= max_sample:
        return records
    step = n / max_sample
    return [records[int(i * step)] for i in range(max_sample)]


def _infer_id_regex_summary(values: List[str]) -> Optional[str]:
    """Summarizes the dominant prefix/pattern of a file's case IDs dynamically."""
    if not values:
        return None
    prefixes = Counter()
    for v in values[:200]:
        m = re.match(r"^([A-Za-z]{2,10})[-_]", v)
        if m:
            prefixes[m.group(1).upper()] += 1
        elif v.isdigit():
            prefixes["NUMERIC_ID"] += 1
        else:
            prefixes["FREEFORM_KEY"] += 1
    if not prefixes:
        return None
    top_pref, top_cnt = prefixes.most_common(1)[0]
    if top_pref in ("NUMERIC_ID", "FREEFORM_KEY"):
        return top_pref
    return f"{top_pref}-* ({round(100 * top_cnt / min(len(values), 200))}%)"


def profile_file_columns(
    records: List[Dict[str, Any]],
    category: Optional[str] = None,
    loaded_playbooks: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """
    Dynamically profiles every column of an individual file using stratified sampling,
    header token similarity, value-type statistics, cardinality ratios, and live
    playbook vocabulary overlap. Produces optimal 1-to-1 column-to-role assignments.
    """
    sample = _stratified_sample(records, max_sample=400)
    all_fields: List[str] = []
    seen = set()
    for r in sample:
        for k in r.keys():
            if not str(k).startswith("_") and k not in seen:
                seen.add(k)
                all_fields.append(k)

    # Extract live vocabulary from whatever playbooks are loaded (zero hardcoded playbook lists)
    pb_ids_upper = set()
    pb_step_ids_upper = set()
    pb_incident_types = set()
    pb_action_tokens = set()
    if loaded_playbooks:
        for pb in loaded_playbooks:
            if pb.get("playbook_id"):
                pb_ids_upper.add(str(pb["playbook_id"]).strip().upper())
            for it in (pb.get("incident_types") or [pb.get("incident_type")]):
                if it:
                    pb_incident_types.add(str(it).strip().lower())
            for st in (pb.get("steps") or []):
                if st.get("step_id"):
                    pb_step_ids_upper.add(str(st["step_id"]).strip().upper())
                sname = st.get("step_name") or st.get("activity") or ""
                pb_action_tokens.update(_tokenize_header(sname))

    # Step 1: Compute per-column statistics and candidate role scores
    col_stats: Dict[str, Dict[str, Any]] = {}
    role_candidates: List[Tuple[float, str, str, str]] = []  # (score, col, role, reason)

    for col in all_fields:
        non_empty = [str(r.get(col)).strip() for r in sample if r.get(col) not in (None, "")]
        n_non_empty = len(non_empty)
        non_empty_rate = round(n_non_empty / max(len(sample), 1), 3)
        unique_vals = set(non_empty)
        n_unique = len(unique_vals)
        cardinality_ratio = round(n_unique / max(n_non_empty, 1), 3)
        avg_len = round(sum(len(v) for v in non_empty) / max(n_non_empty, 1), 1) if non_empty else 0.0
        avg_words = round(sum(len(v.split()) for v in non_empty) / max(n_non_empty, 1), 2) if non_empty else 0.0

        ts_rate = sum(1 for v in non_empty if _is_timestamp_val(v)) / max(n_non_empty, 1)
        ip_rate = sum(1 for v in non_empty if _IPV4_RE.fullmatch(v)) / max(n_non_empty, 1)
        email_rate = sum(1 for v in non_empty if _EMAIL_RE.fullmatch(v)) / max(n_non_empty, 1)
        artefact_rate = sum(1 for v in non_empty if _forensic_artefact_hit(v)) / max(n_non_empty, 1)
        ref_id_rate = sum(1 for v in non_empty if _REF_ID_RE.fullmatch(v)) / max(n_non_empty, 1)
        num_rate = sum(1 for v in non_empty if _NUMERIC_RE.fullmatch(v)) / max(n_non_empty, 1)

        # Live playbook vocabulary hits
        pb_id_hit_rate = (
            sum(1 for v in non_empty if v.upper() in pb_ids_upper) / max(n_non_empty, 1)
            if pb_ids_upper and n_non_empty else 0.0
        )
        step_id_hit_rate = (
            sum(1 for v in non_empty if v.upper() in pb_step_ids_upper) / max(n_non_empty, 1)
            if pb_step_ids_upper and n_non_empty else 0.0
        )
        inc_type_hit_rate = (
            sum(1 for v in non_empty if v.lower().replace(" ", "_") in pb_incident_types) / max(n_non_empty, 1)
            if pb_incident_types and n_non_empty else 0.0
        )
        action_verb_rate = 0.0
        if n_non_empty:
            verb_hits = 0
            for v in non_empty:
                toks = set(_tokenize_header(v))
                if toks & (_ACTION_VERB_HINTS | pb_action_tokens):
                    verb_hits += 1
            action_verb_rate = verb_hits / n_non_empty

        # Detect primary data type of the column
        if not non_empty:
            val_type = "empty"
        elif ts_rate >= 0.7:
            val_type = "timestamp"
        elif ip_rate >= 0.7:
            val_type = "ip_address"
        elif email_rate >= 0.7:
            val_type = "email"
        elif num_rate >= 0.85:
            val_type = "numeric"
        elif avg_len >= 36 and avg_words >= 5:
            val_type = "free_text"
        elif ref_id_rate >= 0.6:
            val_type = "identifier_code"
        else:
            val_type = "categorical_string" if cardinality_ratio <= 0.4 else "string"

        col_stats[col] = {
            "non_empty_rate": non_empty_rate,
            "unique_count": n_unique,
            "cardinality_ratio": cardinality_ratio,
            "avg_length": avg_len,
            "avg_words": avg_words,
            "detected_value_type": val_type,
            "sample_values": non_empty[:3],
            "non_empty_values": non_empty,
            "ts_rate": round(ts_rate, 3),
            "artefact_rate": round(artefact_rate, 3),
        }

        # Evaluate every canonical role by fusing header similarity + value evidence
        for role in CANONICAL_ROLE_CUES:
            h_score = _header_role_score(col, role)
            v_score = 0.0
            reason_parts: List[str] = []
            if h_score >= 0.99:
                reason_parts.append("exact_canonical_header")
            elif h_score >= 0.85:
                reason_parts.append("header_synonym")
            elif h_score >= 0.45:
                reason_parts.append("fuzzy_header")

            if n_non_empty > 0:
                if role == "timestamp" and ts_rate >= 0.65:
                    v_score = 0.78 + 0.20 * ts_rate
                    reason_parts.append("value_timestamp_pattern")
                elif role == "playbook_id" and pb_id_hit_rate >= 0.3:
                    v_score = 0.85 + 0.14 * pb_id_hit_rate
                    reason_parts.append("value_matches_loaded_playbooks")
                elif role == "playbook_step_id" and step_id_hit_rate >= 0.3:
                    v_score = 0.85 + 0.14 * step_id_hit_rate
                    reason_parts.append("value_matches_playbook_steps")
                elif role == "incident_type" and inc_type_hit_rate >= 0.3:
                    v_score = 0.80 + 0.18 * inc_type_hit_rate
                    reason_parts.append("value_matches_incident_taxonomy")
                elif role == "case_id":
                    # Repeating grouping keys (typically 1.5..100 rows per case, or identifier pattern)
                    rows_per_key = n_non_empty / max(n_unique, 1)
                    if ref_id_rate >= 0.6 and (rows_per_key >= 1.2 or n_unique == n_non_empty) and avg_len <= 36:
                        v_score = 0.74 + 0.18 * ref_id_rate
                        reason_parts.append("value_case_grouping_key")
                elif role == "activity":
                    if action_verb_rate >= 0.35 and 1.2 <= avg_words <= 14 and avg_len <= 110 and ts_rate < 0.2 and ip_rate < 0.2:
                        v_score = 0.68 + 0.22 * action_verb_rate
                        reason_parts.append("value_action_phrase_distribution")
                elif role == "evidence_reference":
                    if artefact_rate >= 0.35 and avg_words <= 4.0 and avg_len <= 140 and ts_rate < 0.2:
                        v_score = 0.66 + 0.24 * artefact_rate
                        reason_parts.append("value_forensic_indicator_density")
                elif role == "outcome":
                    if avg_len >= 28 and avg_words >= 4.5 and ts_rate < 0.1:
                        v_score = 0.70 + min(0.18, (avg_len - 28) / 200.0)
                        reason_parts.append("value_freetext_narrative")
                elif role == "source_ip" and ip_rate >= 0.7:
                    v_score = 0.82
                    reason_parts.append("value_ipv4_column")
                elif role in ("sender", "recipient") and email_rate >= 0.7:
                    v_score = 0.72
                    reason_parts.append("value_email_column")
                elif role == "analyst_id" and (email_rate >= 0.5 or (0.02 <= cardinality_ratio <= 0.45 and avg_len <= 32 and ref_id_rate < 0.5 and ts_rate < 0.1 and num_rate < 0.5)):
                    if h_score >= 0.45 or email_rate >= 0.6:
                        v_score = 0.72
                        reason_parts.append("value_actor_cardinality")

            # Fuse header + value evidence
            if h_score >= 0.99:
                fused = 1.0
            elif h_score >= 0.85 and v_score > 0:
                fused = min(0.99, round(max(h_score, v_score) + 0.06, 3))
            elif h_score >= 0.85:
                fused = h_score
            elif h_score >= 0.45 and v_score >= 0.65:
                fused = min(0.96, round(0.45 * h_score + 0.55 * v_score + 0.10, 3))
            else:
                fused = round(max(h_score, v_score), 3)

            if fused >= 0.58:
                role_candidates.append((fused, col, role, "+".join(reason_parts) or "heuristic"))

    # Step 2: Optimal greedy 1-to-1 assignment (highest confidence first, no duplicate target collisions)
    role_candidates.sort(key=lambda x: x[0], reverse=True)
    assigned_col_to_role: Dict[str, Tuple[str, float, str]] = {}
    used_targets = set()

    for score, col, role, reason in role_candidates:
        if col in assigned_col_to_role or role in used_targets:
            continue
        assigned_col_to_role[col] = (role, score, reason)
        used_targets.add(role)

    # Step 3: Build column_profiles & suggested_mapping
    column_profiles: List[Dict[str, Any]] = []
    suggested_mapping: Dict[str, str] = {}
    for col in all_fields:
        low = col.lower().strip().replace(" ", "_").replace("-", "_")
        st = col_stats[col]
        if col in assigned_col_to_role:
            target, conf, reason = assigned_col_to_role[col]
            suggested_mapping[col] = target
        else:
            target, conf, reason = low, 0.0, "unmatched"
            suggested_mapping[col] = low

        column_profiles.append(
            {
                "source_column": col,
                "suggested_target": target,
                "confidence": round(conf, 3),
                "inference_reason": reason,
                "detected_value_type": st["detected_value_type"],
                "non_empty_rate": st["non_empty_rate"],
                "unique_count": st["unique_count"],
                "cardinality_ratio": st["cardinality_ratio"],
                "avg_length": st["avg_length"],
                "sample_values": st["sample_values"],
            }
        )

    # Step 4: Dynamically classify telemetry vs. analyst rows using THIS file's inferred mapping
    analyst_src_cols = {c for c, tgt in suggested_mapping.items() if tgt in _ANALYST_ROLES}
    telemetry_src_cols = {c for c, tgt in suggested_mapping.items() if tgt in _TELEMETRY_ROLES}

    telemetry_rows = 0
    analyst_rows = 0
    mixed_rows = 0
    for r in records:
        present = {k for k, v in r.items() if v not in (None, "") and not str(k).startswith("_")}
        has_ana = bool(present & analyst_src_cols)
        has_tel = bool(present & telemetry_src_cols)
        if has_ana and has_tel:
            mixed_rows += 1
        elif has_ana:
            analyst_rows += 1
        elif has_tel:
            telemetry_rows += 1

    # Dynamically infer dataset category for this individual file
    if "sender" in used_targets and ("subject" in used_targets or "recipient" in used_targets):
        inferred_category = "phishing_telemetry"
    elif "command_line" in used_targets or "script_block_text" in used_targets:
        inferred_category = "suspicious_powershell_telemetry"
    elif "authentication_result" in used_targets and "source_ip" in used_targets:
        inferred_category = "password_spray_telemetry"
    elif analyst_rows + mixed_rows > 0 or "activity" in used_targets:
        inferred_category = "analyst_activity_logs"
    elif telemetry_rows > 0:
        inferred_category = "security_telemetry"
    else:
        inferred_category = category or "unclassified_soc_log"

    # Dynamically summarize this file's Case ID pattern
    case_col = next((c for c, tgt in suggested_mapping.items() if tgt == "case_id"), None)
    inferred_case_id_pattern = (
        _infer_id_regex_summary(col_stats[case_col]["non_empty_values"]) if case_col else None
    )

    low_conf_cols = [c["source_column"] for c in column_profiles if 0.0 < c["confidence"] < 0.85]
    ts_cols = [c["source_column"] for c in column_profiles if c["suggested_target"] == "timestamp" or c["detected_value_type"] == "timestamp"]
    case_cols = [c["source_column"] for c in column_profiles if c["suggested_target"] == "case_id"]

    return {
        "suggested_mapping": suggested_mapping,
        "column_profiles": column_profiles,
        "low_confidence_columns": low_conf_cols,
        "potential_timestamp_columns": ts_cols,
        "potential_case_id_columns": case_cols,
        "inferred_category": inferred_category,
        "inferred_case_id_pattern": inferred_case_id_pattern,
        "telemetry_vs_analyst_breakdown": {
            "total_records": len(records),
            "analyst_activity_rows": analyst_rows,
            "raw_telemetry_rows": telemetry_rows,
            "mixed_rows": mixed_rows,
            "unclassified_rows": max(0, len(records) - analyst_rows - telemetry_rows - mixed_rows),
        },
    }


def assess_individual_file(
    filename: str,
    content: bytes,
    loaded_playbooks: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """
    End-to-end dynamic assessment of a single file from raw bytes:
    detects encoding, format, delimiter/JSON path, parses rows, profiles every
    column individually, and returns per-file parameter & quality diagnostics.
    """
    ext = Path(filename).suffix.lower().lstrip(".")
    detected_delimiter = None
    json_path = None
    encoding = "binary"

    if ext == "xlsx":
        import openpyxl
        wb = openpyxl.load_workbook(io.BytesIO(content), read_only=True, data_only=True)
        ws = wb.active
        rows_iter = ws.iter_rows(values_only=True)
        raw_headers = next(rows_iter, None)
        if not raw_headers:
            wb.close()
            raise ValueError("Excel workbook contains no header row.")
        headers = [str(h).strip() if h is not None else "" for h in raw_headers]
        records = []
        malformed = []
        for row in rows_iter:
            vals = [("" if c is None else str(c).strip()) for c in row]
            if not any(vals):
                continue
            padded = (vals + [""] * len(headers))[:len(headers)]
            records.append({headers[i]: padded[i] for i in range(len(headers)) if headers[i]})
        wb.close()
        detected_format = "xlsx"
    else:
        encoding = detect_encoding_bytes(content)
        text = content.decode(encoding, errors="replace").lstrip("\ufeff")
        stripped = text.lstrip()

        if ext == "xes" or stripped.startswith("<?xml") or stripped.startswith("<log"):
            from backend.app.services.ingestion.parser import parse_xes_bytes
            records, malformed = parse_xes_bytes(text)
            detected_format = "xes"
        elif ext == "json" or (stripped.startswith(("{", "[")) and "\n{" not in stripped[:400]):
            try:
                data = json.loads(text)
                records, malformed, json_path = extract_json_records_dynamically(data)
                detected_format = "json"
            except json.JSONDecodeError:
                # Fallback to JSONL if multi-line JSON objects
                records, malformed = [], []
                for idx, ln in enumerate(text.splitlines(), start=1):
                    if not ln.strip():
                        continue
                    try:
                        obj = json.loads(ln)
                        records.append(flatten_dict(obj) if isinstance(obj, dict) else {"_raw_line": ln})
                    except Exception as exc:
                        malformed.append(idx)
                        records.append({"_raw_line": ln, "_malformed_reason": str(exc)})
                detected_format = "jsonl"
        elif ext in ("jsonl", "ndjson"):
            records, malformed = [], []
            for idx, ln in enumerate(text.splitlines(), start=1):
                if not ln.strip():
                    continue
                try:
                    obj = json.loads(ln)
                    records.append(flatten_dict(obj) if isinstance(obj, dict) else {"_raw_line": ln})
                except Exception as exc:
                    malformed.append(idx)
                    records.append({"_raw_line": ln, "_malformed_reason": str(exc)})
            detected_format = "jsonl"
        else:
            records, malformed, detected_delimiter = parse_delimited_text_dynamically(text)
            detected_format = "tsv" if detected_delimiter == "\t" else "delimited_text"

    profile = profile_file_columns(records, loaded_playbooks=loaded_playbooks)

    return {
        "filename": filename,
        "file_size_bytes": len(content),
        "encoding": encoding,
        "detected_format": detected_format,
        "detected_delimiter": repr(detected_delimiter) if detected_delimiter else None,
        "json_extraction_path": json_path,
        "total_records": len(records),
        "malformed_records": len(malformed),
        "inferred_category": profile["inferred_category"],
        "inferred_case_id_pattern": profile["inferred_case_id_pattern"],
        "suggested_mapping": profile["suggested_mapping"],
        "column_profiles": profile["column_profiles"],
        "low_confidence_columns": profile["low_confidence_columns"],
        "telemetry_vs_analyst_breakdown": profile["telemetry_vs_analyst_breakdown"],
    }


def _cli_main(argv: Sequence[str]) -> int:
    if not argv:
        print("Usage: python3 -m backend.app.services.ingestion.dynamic_profiler <file1> [file2 ...]")
        return 1
    results = []
    for raw_path in argv:
        p = Path(raw_path)
        if not p.exists():
            results.append({"filename": raw_path, "error": "File not found"})
            continue
        try:
            results.append(assess_individual_file(p.name, p.read_bytes()))
        except Exception as exc:
            results.append({"filename": p.name, "error": str(exc)})
    print(json.dumps(results if len(results) > 1 else results[0], indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(_cli_main(sys.argv[1:]))
