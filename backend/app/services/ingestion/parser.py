import csv
import hashlib
import io
import json
import re
import uuid
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Dict, List, Tuple
import chardet

from backend.app.core.config import settings
from backend.app.core.database import db_manager, utc_now_iso
from backend.app.core.security import (
    compute_sha256_bytes,
    validate_upload_constraints,
)

VALID_DATASET_CATEGORIES = {
    "phishing_telemetry",
    "password_spray_telemetry",
    "suspicious_powershell_telemetry",
    "analyst_activity_logs",
    "case_metadata",
    "reference_playbooks",
    "evidence_metadata",
    "ground_truth_annotations",
}

CATEGORY_EXPECTED_FIELDS = {
    "phishing_telemetry": ["sender", "recipient", "subject", "body", "timestamp"],
    "password_spray_telemetry": [
        "timestamp",
        "source_ip",
        "target_account",
        "authentication_result",
    ],
    "suspicious_powershell_telemetry": [
        "timestamp",
        "host",
        "command_line",
        "script_block_text",
    ],
    "analyst_activity_logs": ["case_id", "activity", "timestamp", "analyst_id"],
    "case_metadata": ["case_id", "incident_category", "case_status"],
    "reference_playbooks": ["playbook_id", "version", "incident_type", "step_id"],
    "evidence_metadata": ["evidence_id", "case_id", "evidence_type"],
    "ground_truth_annotations": ["case_id", "conformance_class", "deviation_type"],
}

TIMESTAMP_CANDIDATE_TOKENS = (
    "timestamp",
    "time",
    "date",
    "eventtime",
    "utc",
    "created_at",
    "time:timestamp",
)
CASE_ID_CANDIDATE_TOKENS = (
    "case_id",
    "caseid",
    "investigation_id",
    "incident_id",
    "ticket_id",
    "alert_id",
    "concept:name",
    "trace_id",
)

DEFAULT_FIELD_SYNONYMS = {
    "eventtime": "timestamp",
    "time:timestamp": "timestamp",
    "date": "timestamp",
    "datetime": "timestamp",
    "targetusername": "target_account",
    "user": "username",
    "accountname": "username",
    "activityname": "activity",
    "concept:name": "activity",
    "trace:concept:name": "case_id",
    "caseid": "case_id",
    "incidentid": "case_id",
    "src_ip": "source_ip",
    "ipaddress": "source_ip",
    "dest_ip": "destination_ip",
    "commandline": "command_line",
    "scriptblocktext": "script_block_text",
    "scriptblockid": "script_block_id",
    "parentimage": "parent_image",
    "image": "process_image",
    "newprocessname": "process_image",
    "parentprocessname": "parent_image",
    "processcommandline": "command_line",
    "computer": "host",
    "ipaddress": "source_ip",
    "subjectusername": "username",
    "logontype": "logon_type",
    "status": "authentication_result",
    "substatus": "failure_reason",
    "receiver": "recipient",
    "org:resource": "analyst_id",
    "org:role": "analyst_role",
    "ticket_id": "case_id",
    "ticketid": "case_id",
    "alert_id": "case_id",
    "action": "activity",
    "step": "activity",
    "step_name": "activity",
    "triage_step": "activity",
    "analyst_action": "activity",
    "category": "incident_type",
    "attack_type": "incident_type",
    "alert_type": "incident_type",
    "threat_type": "incident_type",
    "incident_category": "incident_type",
    "analyst": "analyst_id",
    "owner": "analyst_id",
    "assignee": "analyst_id",
    "notes": "outcome",
    "justification_note": "outcome",
    "analyst_note": "outcome",
    "analyst_notes": "outcome",
    "comment": "outcome",
    "comments": "outcome",
    "disposition": "outcome",
    "verdict": "outcome",
    "evidence": "evidence_reference",
    "artifact": "evidence_reference",
    "artefact": "evidence_reference",
    "evd_ref": "evidence_reference",
    "evidence_id": "evidence_reference",
    "step_id": "playbook_step_id",
    "playbook": "playbook_id",
}


def detect_encoding(content: bytes) -> str:
    detected = chardet.detect(content[:32768])
    enc = (detected.get("encoding") or "utf-8").lower()
    if enc in ("ascii", "utf-8-sig"):
        return "utf-8"
    return enc


def parse_csv_bytes(text: str) -> Tuple[List[Dict[str, Any]], List[int]]:
    records: List[Dict[str, Any]] = []
    malformed_rows: List[int] = []
    reader = csv.reader(io.StringIO(text))
    try:
        headers = next(reader)
    except StopIteration:
        raise ValueError("CSV file contains no header row.")
    headers = [h.strip() for h in headers]
    if not any(headers):
        raise ValueError("CSV header row contains no valid column names.")
    expected_len = len(headers)
    for idx, row in enumerate(reader, start=1):
        if not any(cell.strip() for cell in row):
            continue
        if len(row) != expected_len:
            malformed_rows.append(idx)
            padded = (row + [""] * expected_len)[:expected_len]
            rec = dict(zip(headers, padded))
            rec["_malformed_reason"] = f"Column count mismatch: got {len(row)}, expected {expected_len}"
            records.append(rec)
        else:
            records.append(dict(zip(headers, [c.strip() for c in row])))
    return records, malformed_rows




def parse_tsv_bytes(text: str) -> Tuple[List[Dict[str, Any]], List[int]]:
    """Parses tab-separated value (TSV) exports without discarding malformed rows."""
    records: List[Dict[str, Any]] = []
    malformed_rows: List[int] = []
    reader = csv.reader(io.StringIO(text), delimiter="\t")
    try:
        headers = next(reader)
    except StopIteration:
        raise ValueError("TSV file contains no header row.")
    headers = [h.strip() for h in headers]
    if not any(headers):
        raise ValueError("TSV header row contains no valid column names.")
    expected_len = len(headers)
    for idx, row in enumerate(reader, start=1):
        if not any(cell.strip() for cell in row):
            continue
        if len(row) != expected_len:
            malformed_rows.append(idx)
            padded = (row + [""] * expected_len)[:expected_len]
            rec = dict(zip(headers, padded))
            rec["_malformed_reason"] = f"Column count mismatch: got {len(row)}, expected {expected_len}"
            records.append(rec)
        else:
            records.append(dict(zip(headers, [c.strip() for c in row])))
    return records, malformed_rows


def parse_xlsx_bytes(content: bytes) -> Tuple[List[Dict[str, Any]], List[int]]:
    """Parses Microsoft Excel (.xlsx) sheets into flat record dictionaries using openpyxl."""
    import openpyxl

    wb = openpyxl.load_workbook(io.BytesIO(content), read_only=True, data_only=True)
    ws = wb.active
    rows_iter = ws.iter_rows(values_only=True)
    try:
        raw_headers = next(rows_iter)
    except StopIteration:
        wb.close()
        raise ValueError("Excel workbook contains no header row.")
    headers = [str(h).strip() if h is not None else "" for h in raw_headers]
    if not any(headers):
        wb.close()
        raise ValueError("Excel header row contains no valid column names.")

    records: List[Dict[str, Any]] = []
    malformed: List[int] = []
    for idx, row in enumerate(rows_iter, start=1):
        vals = [("" if c is None else str(c).strip()) for c in row]
        if not any(vals):
            continue
        padded = (vals + [""] * len(headers))[:len(headers)]
        rec = {headers[i]: padded[i] for i in range(len(headers)) if headers[i]}
        records.append(rec)
    wb.close()
    if not records:
        raise ValueError("Excel workbook contains no data rows.")
    return records, malformed


def parse_json_bytes(text: str) -> Tuple[List[Dict[str, Any]], List[int]]:
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Malformed JSON file: {exc}") from exc
    if isinstance(data, dict):
        items = None
        for wrap_key in ("records", "events", "actions", "logs", "data", "items", "rows", "cases"):
            if wrap_key in data and isinstance(data[wrap_key], list):
                items = data[wrap_key]
                break
        if items is None:
            items = [data]
    elif isinstance(data, list):
        items = data
    else:
        raise ValueError("JSON root must be an array of objects or a structured object.")

    records: List[Dict[str, Any]] = []
    malformed: List[int] = []
    for idx, item in enumerate(items, start=1):
        if isinstance(item, dict):
            # Flatten nested Windows Event Log 'event_data' objects while preserving original keys
            if isinstance(item.get("event_data"), dict):
                flat = {k: v for k, v in item.items() if k != "event_data"}
                for ed_k, ed_v in item["event_data"].items():
                    if ed_k not in flat:
                        flat[ed_k] = ed_v
                records.append(flat)
            else:
                records.append(item)
        else:
            malformed.append(idx)
            records.append({"_raw_value": str(item), "_malformed_reason": "Record is not a JSON object"})
    return records, malformed


def parse_jsonl_bytes(text: str) -> Tuple[List[Dict[str, Any]], List[int]]:
    records: List[Dict[str, Any]] = []
    malformed: List[int] = []
    for idx, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped:
            continue
        try:
            obj = json.loads(stripped)
            if isinstance(obj, dict):
                records.append(obj)
            else:
                malformed.append(idx)
                records.append({"_raw_line": stripped, "_malformed_reason": "JSONL line is not a JSON object"})
        except json.JSONDecodeError as exc:
            malformed.append(idx)
            records.append({"_raw_line": stripped, "_malformed_reason": f"Invalid JSONL syntax: {exc}"})
    if not records:
        raise ValueError("JSONL/NDJSON file contains no records.")
    return records, malformed


def parse_xes_bytes(text: str) -> Tuple[List[Dict[str, Any]], List[int]]:
    """Parses IEEE 1849-2016 XES XML event logs into flat event dictionaries."""
    try:
        root = ET.fromstring(text)
    except ET.ParseError as exc:
        raise ValueError(f"Malformed XES XML structure: {exc}") from exc

    def strip_ns(tag: str) -> str:
        return tag.split("}", 1)[-1] if "}" in tag else tag

    if strip_ns(root.tag) != "log":
        raise ValueError(f"Invalid XES root element '{root.tag}'; expected '<log>'.")

    records: List[Dict[str, Any]] = []
    malformed: List[int] = []
    row_idx = 0
    for trace in root:
        if strip_ns(trace.tag) != "trace":
            continue
        trace_attrs: Dict[str, Any] = {}
        for child in trace:
            ctag = strip_ns(child.tag)
            if ctag in ("string", "date", "int", "float", "boolean"):
                key = child.attrib.get("key", "")
                val = child.attrib.get("value", "")
                if key == "concept:name":
                    trace_attrs["case_id"] = val
                    trace_attrs["trace:concept:name"] = val
                else:
                    trace_attrs[f"trace:{key}"] = val
            elif ctag == "event":
                row_idx += 1
                ev_dict = dict(trace_attrs)
                for ev_attr in child:
                    etag = strip_ns(ev_attr.tag)
                    if etag in ("string", "date", "int", "float", "boolean"):
                        k = ev_attr.attrib.get("key", "")
                        v = ev_attr.attrib.get("value", "")
                        ev_dict[k] = v
                if "concept:name" in ev_dict and "activity" not in ev_dict:
                    ev_dict["activity"] = ev_dict["concept:name"]
                if "time:timestamp" in ev_dict and "timestamp" not in ev_dict:
                    ev_dict["timestamp"] = ev_dict["time:timestamp"]
                if "org:resource" in ev_dict and "analyst_id" not in ev_dict:
                    ev_dict["analyst_id"] = ev_dict["org:resource"]
                if not ev_dict.get("case_id") or not ev_dict.get("activity"):
                    malformed.append(row_idx)
                    ev_dict["_malformed_reason"] = "XES event missing trace concept:name (case_id) or event concept:name (activity)"
                records.append(ev_dict)
    if not records:
        raise ValueError("XES log contains no <event> elements.")
    return records, malformed



_ISO_TS_VAL_RE = re.compile(r"^\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}")
_CASE_VAL_RE = re.compile(r"^(?:CASE|SOC|INC|ALRT|TKT|TICKET)-[A-Z0-9_-]{2,24}$", re.IGNORECASE)
_EVD_VAL_RE = re.compile(r"(?:EVD-|EVT-|SIEM-|EDR-|https?://|\b[a-f0-9]{32,64}\b|\b(?:\d{1,3}\.){3}\d{1,3}\b)", re.IGNORECASE)
_TELEMETRY_ONLY_KEYS = {"command_line", "script_block_text", "process_image", "parent_image", "src_ip", "source_ip", "destination_ip", "event_id", "logon_type"}
_ANALYST_KEYS = {"activity", "playbook_step_id", "analyst_id", "justification_note", "outcome", "action", "triage_step", "analyst_action"}


def profile_schema_with_heuristics(records: List[Dict[str, Any]], category: str) -> Dict[str, Any]:
    """
    Profiles an arbitrary uploaded file's columns using both header synonym matching
    and cell-value heuristics (ISO timestamps, case ID patterns, forensic indicators,
    long free-text notes). Returns confidence scores and whether human confirmation
    is recommended before normalization.
    """
    sample = records[:100]
    all_fields: List[str] = []
    seen = set()
    for r in sample:
        for k in r.keys():
            if not k.startswith("_") and k not in seen:
                seen.add(k)
                all_fields.append(k)

    column_profiles: List[Dict[str, Any]] = []
    suggested_mapping: Dict[str, str] = {}
    used_targets = set()

    for col in all_fields:
        low = col.lower().strip().replace(" ", "_").replace("-", "_")
        non_empty = [str(r.get(col)).strip() for r in sample if r.get(col) not in (None, "")]
        sample_vals = non_empty[:3]

        target = None
        confidence = 0.0
        reason = "unmatched"

        if low in CANONICAL_ANALYST_TARGETS:
            target = low
            confidence = 1.0
            reason = "exact_canonical_header"
        elif low in DEFAULT_FIELD_SYNONYMS:
            target = DEFAULT_FIELD_SYNONYMS[low]
            confidence = 0.92
            reason = "header_synonym"
        elif non_empty:
            ts_hits = sum(1 for v in non_empty if _ISO_TS_VAL_RE.match(v)) / len(non_empty)
            case_hits = sum(1 for v in non_empty if _CASE_VAL_RE.match(v)) / len(non_empty)
            evd_hits = sum(1 for v in non_empty if _EVD_VAL_RE.search(v)) / len(non_empty)
            avg_len = sum(len(v) for v in non_empty) / len(non_empty)
            if ts_hits >= 0.7 and "timestamp" not in used_targets:
                target, confidence, reason = "timestamp", round(0.75 + 0.2 * ts_hits, 2), "value_heuristic_iso_timestamp"
            elif case_hits >= 0.6 and "case_id" not in used_targets:
                target, confidence, reason = "case_id", round(0.72 + 0.2 * case_hits, 2), "value_heuristic_case_id_pattern"
            elif evd_hits >= 0.4 and "evidence_reference" not in used_targets and avg_len < 120:
                target, confidence, reason = "evidence_reference", round(0.65 + 0.2 * evd_hits, 2), "value_heuristic_forensic_indicator"
            elif avg_len >= 32 and "outcome" not in used_targets:
                target, confidence, reason = "outcome", 0.68, "value_heuristic_long_freetext_note"

        if target:
            suggested_mapping[col] = target
            used_targets.add(target)
        else:
            suggested_mapping[col] = low

        column_profiles.append(
            {
                "source_column": col,
                "suggested_target": suggested_mapping[col],
                "confidence": confidence,
                "inference_reason": reason,
                "non_empty_rate": round(len(non_empty) / max(len(sample), 1), 3),
                "sample_values": sample_vals,
            }
        )

    # Telemetry vs Analyst activity separation estimate
    telemetry_rows = 0
    analyst_rows = 0
    mixed_rows = 0
    for r in records:
        present_low = {k.lower() for k, v in r.items() if v not in (None, "") and not k.startswith("_")}
        has_tel = bool(present_low & _TELEMETRY_ONLY_KEYS)
        has_ana = bool(present_low & _ANALYST_KEYS)
        if has_ana and has_tel:
            mixed_rows += 1
        elif has_ana:
            analyst_rows += 1
        elif has_tel:
            telemetry_rows += 1

    low_conf_cols = [c["source_column"] for c in column_profiles if 0.0 < c["confidence"] < 0.85]
    expected = CATEGORY_EXPECTED_FIELDS.get(category, [])
    missing_expected = [ef for ef in expected if ef not in used_targets]

    return {
        "suggested_mapping": suggested_mapping,
        "column_profiles": column_profiles,
        "low_confidence_columns": low_conf_cols,
        "missing_expected_fields": missing_expected,
        "needs_human_confirmation": bool(low_conf_cols or missing_expected),
        "telemetry_vs_analyst_breakdown": {
            "total_records": len(records),
            "analyst_activity_rows": analyst_rows,
            "raw_telemetry_rows": telemetry_rows,
            "mixed_rows": mixed_rows,
            "unclassified_rows": max(0, len(records) - analyst_rows - telemetry_rows - mixed_rows),
        },
    }


CANONICAL_ANALYST_TARGETS = {
    "case_id", "activity", "timestamp", "incident_type", "analyst_id", "analyst_role",
    "playbook_id", "playbook_version", "playbook_step_id", "activity_status",
    "outcome", "source_system", "evidence_reference",
}


def infer_schema_details(records: List[Dict[str, Any]], category: str) -> Dict[str, Any]:
    all_fields = []
    seen = set()
    for r in records[:100]:
        for k in r.keys():
            if not k.startswith("_") and k not in seen:
                seen.add(k)
                all_fields.append(k)

    ts_cols = [
        f for f in all_fields if any(tok in f.lower() for tok in TIMESTAMP_CANDIDATE_TOKENS)
    ]
    case_cols = [
        f for f in all_fields if any(tok in f.lower() for tok in CASE_ID_CANDIDATE_TOKENS)
    ]
    inferred_mapping = {}
    for f in all_fields:
        low = f.lower().replace(" ", "_")
        if low in DEFAULT_FIELD_SYNONYMS:
            inferred_mapping[f] = DEFAULT_FIELD_SYNONYMS[low]
        else:
            inferred_mapping[f] = low

    expected = CATEGORY_EXPECTED_FIELDS.get(category, [])
    mapped_targets = set(inferred_mapping.values())
    missing_expected = [ef for ef in expected if ef not in mapped_targets]

    schema_profile = profile_schema_with_heuristics(records, category)
    return {
        "detected_fields": all_fields,
        "potential_timestamp_columns": ts_cols,
        "potential_case_id_columns": case_cols,
        "inferred_schema_mapping": schema_profile["suggested_mapping"],
        "missing_expected_fields": missing_expected,
        "schema_profile": schema_profile,
    }


def ingest_dataset_file(
    filename: str,
    content: bytes,
    category: str,
    dataset_name: str = None,
    source_url: str = "",
    source_organization: str = "Local Researcher Upload",
    dataset_version: str = "1.0",
    acquisition_date: str = None,
    license_info: str = "Academic Research / CC-BY-4.0",
) -> Dict[str, Any]:
    """
    Ingests an uploaded dataset file, preserves the original raw file unchanged on disk,
    calculates its SHA-256 checksum, inspects records without silently discarding any,
    and writes provenance and ingestion job summaries to the relational database.
    """
    if category not in VALID_DATASET_CATEGORIES:
        raise ValueError(
            f"Invalid dataset category '{category}'. Must be one of {sorted(VALID_DATASET_CATEGORIES)}"
        )

    safe_name, file_format = validate_upload_constraints(filename, content)
    if file_format == "xlsx":
        encoding = "binary/xlsx"
        records, malformed_rows = parse_xlsx_bytes(content)
    else:
        encoding = detect_encoding(content)
        text = content.decode(encoding, errors="replace")
        if file_format == "csv":
            records, malformed_rows = parse_csv_bytes(text)
        elif file_format == "tsv":
            records, malformed_rows = parse_tsv_bytes(text)
        elif file_format == "json":
            records, malformed_rows = parse_json_bytes(text)
        elif file_format in ("jsonl", "ndjson"):
            records, malformed_rows = parse_jsonl_bytes(text)
        elif file_format == "xes":
            records, malformed_rows = parse_xes_bytes(text)
        else:
            raise ValueError(f"Unsupported format: {file_format}")

    dataset_id = f"DS-{uuid.uuid4().hex[:8].upper()}"
    file_id = f"FILE-{uuid.uuid4().hex[:8].upper()}"
    job_id = f"JOB-{uuid.uuid4().hex[:8].upper()}"
    manifest_id = f"MAN-{uuid.uuid4().hex[:8].upper()}"
    now_iso = utc_now_iso()
    acq_date = acquisition_date or now_iso[:10]
    sha256_digest = compute_sha256_bytes(content)

    # Preserve raw file unchanged on disk
    stored_raw_path = settings.raw_storage_dir / f"{dataset_id}_{safe_name}"
    stored_raw_path.write_bytes(content)

    schema_info = infer_schema_details(records, category)
    malformed_set = set(malformed_rows)

    seen_hashes = set()
    accepted_count = 0
    rejected_count = 0
    duplicate_count = 0
    warning_count = 0
    associated_cases = set()

    raw_rows_to_insert = []
    for idx, rec in enumerate(records, start=1):
        canonical_payload = json.dumps(rec, sort_keys=True)
        rec_hash = hashlib.sha256(canonical_payload.encode("utf-8")).hexdigest()
        is_dup = 1 if rec_hash in seen_hashes else 0
        seen_hashes.add(rec_hash)
        is_mal = 1 if idx in malformed_set else 0

        warnings = []
        if is_dup:
            duplicate_count += 1
            warnings.append("Exact duplicate record hash detected in dataset")
        if is_mal:
            rejected_count += 1
            warnings.append(rec.get("_malformed_reason", "Malformed record structure"))
        else:
            accepted_count += 1

        # Check for empty values in key columns
        empty_keys = [k for k, v in rec.items() if v in ("", None) and not k.startswith("_")]
        if empty_keys:
            warnings.append(f"Empty fields: {', '.join(empty_keys[:4])}")
        if warnings and not is_mal:
            warning_count += 1

        # Track candidate case IDs
        for ccol in schema_info["potential_case_id_columns"]:
            val = rec.get(ccol)
            if val and isinstance(val, str) and val.strip():
                associated_cases.add(val.strip())

        raw_rows_to_insert.append(
            (
                f"RAW-{dataset_id}-{idx:05d}",
                dataset_id,
                idx,
                canonical_payload,
                rec_hash,
                is_mal,
                is_dup,
                json.dumps(warnings),
                now_iso,
            )
        )

    with db_manager.connection() as conn:
        conn.execute(
            """
            INSERT INTO datasets (
                dataset_id, name, category, source_url, source_organization,
                dataset_version, acquisition_date, upload_date, license_info,
                processing_status, normalization_version, record_count,
                accepted_count, rejected_count, duplicate_count, warning_count
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                dataset_id,
                dataset_name or safe_name,
                category,
                source_url,
                source_organization,
                dataset_version,
                acq_date,
                now_iso,
                license_info,
                "inspected",
                "norm-v1.0",
                len(records),
                accepted_count,
                rejected_count,
                duplicate_count,
                warning_count,
            ),
        )
        conn.execute(
            """
            INSERT INTO dataset_files (
                file_id, dataset_id, original_filename, stored_raw_path,
                file_format, file_size_bytes, encoding, sha256_checksum, uploaded_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                file_id,
                dataset_id,
                safe_name,
                str(stored_raw_path),
                file_format,
                len(content),
                encoding,
                sha256_digest,
                now_iso,
            ),
        )
        conn.execute(
            """
            INSERT INTO source_manifest (
                manifest_id, dataset_id, original_filename, original_source_url,
                source_organization, dataset_version, acquisition_date, upload_date,
                file_format, file_size_bytes, license_information, sha256_checksum,
                processing_status, normalization_version, associated_case_ids_json,
                last_verified_at, integrity_status
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                manifest_id,
                dataset_id,
                safe_name,
                source_url,
                source_organization,
                dataset_version,
                acq_date,
                now_iso,
                file_format,
                len(content),
                license_info,
                sha256_digest,
                "inspected",
                "norm-v1.0",
                json.dumps(sorted(associated_cases)),
                now_iso,
                "VERIFIED",
            ),
        )
        conn.executemany(
            """
            INSERT INTO raw_records (
                raw_record_id, dataset_id, row_index, raw_payload_json,
                record_hash, is_malformed, is_duplicate, parse_warnings_json, ingested_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            raw_rows_to_insert,
        )
        conn.execute(
            """
            INSERT INTO ingestion_jobs (
                job_id, dataset_id, file_id, status, total_records,
                accepted_records, rejected_records, duplicate_records, warning_records,
                inferred_timestamp_cols_json, inferred_case_id_cols_json,
                detected_fields_json, missing_fields_json, error_summary,
                started_at, completed_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                job_id,
                dataset_id,
                file_id,
                "completed",
                len(records),
                accepted_count,
                rejected_count,
                duplicate_count,
                warning_count,
                json.dumps(schema_info["potential_timestamp_columns"]),
                json.dumps(schema_info["potential_case_id_columns"]),
                json.dumps(schema_info["detected_fields"]),
                json.dumps(schema_info["missing_expected_fields"]),
                None,
                now_iso,
                now_iso,
            ),
        )

    db_manager.log_audit(
        actor="researcher",
        action_type="DATASET_INGESTED",
        entity_type="dataset",
        entity_id=dataset_id,
        details={
            "filename": safe_name,
            "category": category,
            "sha256": sha256_digest,
            "total_records": len(records),
            "accepted": accepted_count,
            "rejected": rejected_count,
            "duplicates": duplicate_count,
        },
    )

    return {
        "dataset_id": dataset_id,
        "file_id": file_id,
        "job_id": job_id,
        "manifest_id": manifest_id,
        "original_filename": safe_name,
        "category": category,
        "file_format": file_format,
        "file_size_bytes": len(content),
        "encoding": encoding,
        "sha256_checksum": sha256_digest,
        "summary": {
            "total_records": len(records),
            "accepted_count": accepted_count,
            "rejected_count": rejected_count,
            "duplicate_count": duplicate_count,
            "warning_count": warning_count,
        },
        "inspection": schema_info,
        "associated_case_ids": sorted(associated_cases),
        "preview_records": records[:10],
    }


def clear_previous_analysis_results() -> Dict[str, Any]:
    """
    Clears all previously uploaded datasets, normalized telemetry/analyst events,
    cases, conformance runs, and validation results so each new upload yields
    fresh results, while preserving all playbooks and institutional sources.
    """
    transient_tables = [
        "deviation_findings",
        "conformance_results",
        "ai_assessments",
        "human_review_records",
        "evaluation_metrics",
        "research_experiments",
        "validation_results",
        "processing_runs",
        "case_event_associations",
        "evidence_references",
        "ground_truth_labels",
        "analyst_activities",
        "normalized_events",
        "cases",
        "raw_records",
        "ingestion_jobs",
        "schema_mappings",
        "source_manifest",
        "dataset_files",
        "datasets",
    ]
    cleared_counts: Dict[str, int] = {}
    with db_manager.connection() as conn:
        for tbl in transient_tables:
            row = conn.execute(f"SELECT COUNT(*) AS cnt FROM {tbl}").fetchone()
            cleared_counts[tbl] = int(row["cnt"]) if row else 0
            conn.execute(f"DELETE FROM {tbl}")
        pb_cnt = conn.execute("SELECT COUNT(*) AS cnt FROM playbooks").fetchone()["cnt"]
    return {
        "status": "cleared",
        "cleared_records_by_table": cleared_counts,
        "preserved_playbooks": int(pb_cnt),
    }
