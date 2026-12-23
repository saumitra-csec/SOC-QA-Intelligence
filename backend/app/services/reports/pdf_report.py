"""
Plain-Language PDF Audit Report Generator for SOC-QA Intelligence.

Produces a clean, white-background, orange-accented printable PDF report translating
process conformance, STQS v1.0 scores, forensic artefact checks, and data quality
findings into clear, layman-friendly explanations and actionable recommendations.
"""

from __future__ import annotations

import io
from collections import Counter
from typing import Any, Dict, List, Tuple
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from backend.app.core.database import db_manager, utc_now_iso
from backend.app.services.process_mining.contracts import pm4py_service

# Clean printable palette: white paper, deep charcoal ink, warm orange accents
ORANGE_PRIMARY = colors.HexColor("#EA580C")
ORANGE_SOFT_BG = colors.HexColor("#FFF7ED")
ORANGE_BORDER = colors.HexColor("#FDBA74")
INK_DARK = colors.HexColor("#111827")
INK_MUTED = colors.HexColor("#4B5563")
BORDER_LIGHT = colors.HexColor("#E5E7EB")
ROW_ALT_BG = colors.HexColor("#F9FAFB")


def _fmt_category(cat: str) -> str:
    return (cat or "Unknown").replace("_", " ").title()


def _load_step_name_lookup() -> Dict[str, str]:
    with db_manager.connection() as conn:
        rows = conn.execute("SELECT step_id, step_name FROM playbook_steps").fetchall()
    return {r["step_id"]: r["step_name"] for r in rows}


def _load_recent_dataset_provenance() -> List[Dict[str, Any]]:
    with db_manager.connection() as conn:
        rows = conn.execute(
            """
            SELECT d.dataset_id, d.name, d.record_count, d.accepted_count,
                   d.rejected_count, d.duplicate_count, d.warning_count,
                   f.original_filename, f.file_format, f.sha256_checksum, f.uploaded_at
            FROM datasets d
            LEFT JOIN dataset_files f ON f.dataset_id = d.dataset_id
            ORDER BY d.upload_date DESC
            LIMIT 10
            """
        ).fetchall()
    return [dict(r) for r in rows]


def build_plain_language_report_data(
    matching_mode: str = "dynamic",
    include_full_appendix: bool = False,
    top_drifting_limit: int = 15,
) -> Dict[str, Any]:
    """
    Aggregates current workspace cases, STQS scores, deviations, and dataset provenance
    into a plain-English audit structure ready for PDF rendering or JSON preview.
    """
    norm_mode = "dynamic" if (matching_mode or "dynamic").lower() == "dynamic" else "strict"
    stqs_all = pm4py_service.evaluate_all_cases_standardized_triage_scale(matching_mode=norm_mode)
    step_names = _load_step_name_lookup()
    datasets = _load_recent_dataset_provenance()

    case_evals = stqs_all.get("case_evaluations", [])
    total_cases = len(case_evals)

    conformant_count = 0
    drifted_count = 0
    premature_count = 0
    low_doc_count = 0
    missing_ev_cases = 0
    borderline_review_total = 0

    skipped_counter: Counter = Counter()
    reordered_counter: Counter = Counter()
    additional_counter: Counter = Counter()
    band_counter: Counter = Counter()

    drifting_cases: List[Dict[str, Any]] = []
    all_case_rows: List[Dict[str, Any]] = []

    for ev in case_evals:
        band = ev.get("stqs_band_code", "STQS-2")
        band_counter[band] += 1
        per_pb = ev.get("per_playbook_conformance", [])
        pinned_id = ev.get("pinned_playbook_version_id")
        primary = next((p for p in per_pb if p.get("playbook_version_id") == pinned_id), per_pb[0] if per_pb else {})

        skipped = primary.get("skipped_activities", [])
        reordered = primary.get("reordered_activities", [])
        repeated = primary.get("repeated_activities", [])
        additional = primary.get("additional_activities", [])
        premature = bool(primary.get("is_premature_termination", False))
        is_conf = bool(primary.get("is_conformant", False))
        review_q = ev.get("human_review_queue", [])
        borderline_review_total += len(review_q)

        if is_conf:
            conformant_count += 1
        else:
            drifted_count += 1
        if premature:
            premature_count += 1

        scores = ev.get("orthogonal_scores", {})
        s_conf = float(scores.get("process_conformance_score", 0.0))
        s_inv = float(scores.get("investigation_quality_score", 0.0))
        s_doc = float(scores.get("documentation_quality_score", 0.0))
        stqs_idx = float(ev.get("standardized_triage_quality_index", 0.0))

        if s_doc < 80.0:
            low_doc_count += 1
        if s_inv < 80.0:
            missing_ev_cases += 1

        for sid in skipped:
            skipped_counter[sid] += 1
        for sid in reordered:
            reordered_counter[sid] += 1
        for act in additional:
            additional_counter[act] += 1

        # Plain-English diagnosis for this case
        issues_plain: List[str] = []
        if premature:
            issues_plain.append("Closed early before finishing the final required step.")
        if skipped:
            readable = ", ".join(step_names.get(s, s) for s in skipped[:3])
            more = f" (+{len(skipped) - 3} more)" if len(skipped) > 3 else ""
            issues_plain.append(f"Missed required step(s): {readable}{more}.")
        if reordered:
            readable = ", ".join(step_names.get(s, s) for s in reordered[:2])
            issues_plain.append(f"Performed out of sequence: {readable}.")
        if additional:
            issues_plain.append(f"{len(additional)} action(s) did not match the assigned playbook.")
        if s_doc < 80.0:
            issues_plain.append("Analyst notes or supporting evidence references were thin or incomplete.")
        if review_q:
            issues_plain.append(f"{len(review_q)} borderline action match(es) need human auditor review.")
        if not issues_plain:
            issues_plain.append("Followed the playbook in order with adequate evidence and notes.")

        case_summary = {
            "case_id": ev["case_id"],
            "attack_type": _fmt_category(ev.get("incident_category", "")),
            "stqs_index": stqs_idx,
            "stqs_band": band,
            "s_conf": s_conf,
            "s_inv": s_inv,
            "s_doc": s_doc,
            "is_conformant": is_conf,
            "deviation_count": len(skipped) + len(reordered) + len(repeated) + len(additional) + (1 if premature else 0),
            "plain_summary": " ".join(issues_plain),
        }
        all_case_rows.append(case_summary)
        if not is_conf or s_doc < 80.0 or premature:
            drifting_cases.append(case_summary)

    drifting_cases.sort(key=lambda x: (x["stqs_index"], -x["deviation_count"]))
    mean_stqs = round(sum(c["stqs_index"] for c in all_case_rows) / total_cases, 1) if total_cases else 0.0
    mean_conf = round(sum(c["s_conf"] for c in all_case_rows) / total_cases, 1) if total_cases else 0.0
    mean_inv = round(sum(c["s_inv"] for c in all_case_rows) / total_cases, 1) if total_cases else 0.0
    mean_doc = round(sum(c["s_doc"] for c in all_case_rows) / total_cases, 1) if total_cases else 0.0
    conf_pct = round((conformant_count / total_cases) * 100.0, 1) if total_cases else 0.0

    # Plain-English Executive Verdict Bullets
    verdict_bullets: List[str] = []
    if total_cases == 0:
        verdict_bullets.append("No analyzed cases are currently loaded in the workspace. Upload a triage log file to populate this report.")
    else:
        verdict_bullets.append(
            f"Overall triage health is {mean_stqs}/100 (STQS v1.0). {conformant_count} of {total_cases} cases ({conf_pct}%) followed their assigned defense playbook without procedural drift."
        )
        if premature_count > 0:
            verdict_bullets.append(
                f"{premature_count} case(s) closed prematurely before completing the final mandatory containment or closure step."
            )
        if low_doc_count > 0:
            verdict_bullets.append(
                f"{low_doc_count} case(s) had weak documentation or missing proof pointers (IPs, hashes, ticket IDs), pulling down the documentation score ({mean_doc}/100)."
            )
        if borderline_review_total > 0:
            verdict_bullets.append(
                f"{borderline_review_total} analyst action(s) had borderline semantic similarity (62%-78%) and were held for human auditor review rather than auto-accepted."
            )

    # What Went Missing
    what_went_missing: List[str] = []
    if skipped_counter:
        for sid, cnt in skipped_counter.most_common(6):
            what_went_missing.append(
                f"Skipped mandatory step '{step_names.get(sid, sid)}' ({sid}) in {cnt} case(s)."
            )
    if missing_ev_cases > 0:
        what_went_missing.append(
            f"Missing or incomplete supporting evidence in {missing_ev_cases} case(s) (no artefact pointer or extracted forensic indicator)."
        )
    if low_doc_count > 0:
        what_went_missing.append(
            f"Thin or stub analyst notes in {low_doc_count} case(s) (notes lacked concrete forensic details or justification)."
        )
    total_rejected = sum(int(d.get("rejected_count") or 0) for d in datasets)
    total_dups = sum(int(d.get("duplicate_count") or 0) for d in datasets)
    if total_rejected > 0 or total_dups > 0:
        what_went_missing.append(
            f"Source file hygiene issues: {total_rejected} malformed row(s) and {total_dups} duplicate record(s) flagged during ingestion."
        )
    if not what_went_missing:
        what_went_missing.append("No mandatory steps, evidence pointers, or required documentation fields were missing.")

    # What Went Wrong
    what_went_wrong: List[str] = []
    if premature_count > 0:
        what_went_wrong.append(
            f"Premature closure: {premature_count} case(s) ended before the final required playbook step was performed."
        )
    if reordered_counter:
        for sid, cnt in reordered_counter.most_common(5):
            what_went_wrong.append(
                f"Out-of-order execution: '{step_names.get(sid, sid)}' ({sid}) was performed out of sequence in {cnt} case(s)."
            )
    if additional_counter:
        top_unmapped = ", ".join(f"'{a}' ({c}x)" for a, c in additional_counter.most_common(4))
        what_went_wrong.append(
            f"Off-playbook or unmapped actions detected: {top_unmapped}."
        )
    if borderline_review_total > 0:
        what_went_wrong.append(
            f"{borderline_review_total} action(s) fell into the 62%-78% semantic confidence band and require manual verification."
        )
    if not what_went_wrong:
        what_went_wrong.append("No sequence inversions, off-playbook actions, or premature closures were detected.")

    # How to Fix It (Actionable Recommendations)
    recommendations: List[str] = []
    if premature_count > 0:
        recommendations.append(
            "Enforce a pre-closure checklist in your SOAR/ticketing tool so analysts cannot close a case until the final mandatory playbook step is logged."
        )
    if skipped_counter:
        top_sid, _ = skipped_counter.most_common(1)[0]
        recommendations.append(
            f"Prioritize analyst coaching and playbook reminders on '{step_names.get(top_sid, top_sid)}' ({top_sid}), which was the most frequently skipped required step."
        )
    if low_doc_count > 0 or missing_ev_cases > 0:
        recommendations.append(
            "Require at least one concrete forensic indicator (IP address, file hash, domain, or SIEM/EDR query ID) in every step note before marking triage complete."
        )
    if additional_counter:
        recommendations.append(
            "Standardize SIEM/SOAR export headers and include canonical playbook_step_id values (or add recurring legitimate actions to your playbook's permitted alternatives)."
        )
    if reordered_counter:
        recommendations.append(
            "Review whether out-of-order steps reflect analyst shortcuts or an outdated playbook sequence that should be updated in the next playbook version."
        )
    if not recommendations:
        recommendations.append(
            "Current triage logs meet playbook conformance and documentation standards. Continue periodic spot-audits across new attack scenarios."
        )

    return {
        "generated_at_utc": utc_now_iso(),
        "matching_mode": norm_mode,
        "include_full_appendix": include_full_appendix,
        "summary": {
            "total_cases": total_cases,
            "conformant_cases": conformant_count,
            "drifted_cases": drifted_count,
            "conformance_rate_pct": conf_pct,
            "mean_stqs_index": mean_stqs,
            "mean_process_conformance": mean_conf,
            "mean_investigation_quality": mean_inv,
            "mean_documentation_quality": mean_doc,
            "premature_closures": premature_count,
            "borderline_review_count": borderline_review_total,
            "band_distribution": dict(band_counter),
        },
        "verdict_bullets": verdict_bullets,
        "what_went_missing": what_went_missing,
        "what_went_wrong": what_went_wrong,
        "recommendations": recommendations,
        "datasets": datasets,
        "top_drifting_cases": drifting_cases[: max(1, top_drifting_limit)],
        "total_drifting_cases": len(drifting_cases),
        "all_cases": all_case_rows if include_full_appendix else [],
    }


def _page_chrome(canvas, doc) -> None:
    canvas.saveState()
    w, h = A4
    # Subtle top orange accent bar
    canvas.setFillColor(ORANGE_PRIMARY)
    canvas.rect(0, h - 4 * mm, w, 4 * mm, fill=1, stroke=0)
    # Footer
    canvas.setStrokeColor(BORDER_LIGHT)
    canvas.setLineWidth(0.5)
    canvas.line(18 * mm, 14 * mm, w - 18 * mm, 14 * mm)
    canvas.setFont("Helvetica", 8)
    canvas.setFillColor(INK_MUTED)
    canvas.drawString(18 * mm, 9.5 * mm, "SOC-QA Intelligence  |  Plain-Language Triage Quality Audit Report")
    canvas.drawRightString(w - 18 * mm, 9.5 * mm, f"Page {doc.page}")
    canvas.restoreState()


def generate_plain_language_pdf_bytes(
    matching_mode: str = "dynamic",
    include_full_appendix: bool = False,
    top_drifting_limit: int = 15,
) -> Tuple[bytes, Dict[str, Any]]:
    """Generates a white-background, orange-accented printable PDF report and returns (pdf_bytes, report_data)."""
    data = build_plain_language_report_data(
        matching_mode=matching_mode,
        include_full_appendix=include_full_appendix,
        top_drifting_limit=top_drifting_limit,
    )

    buf = io.BytesIO()
    doc = SimpleDocTemplate(
        buf,
        pagesize=A4,
        leftMargin=18 * mm,
        rightMargin=18 * mm,
        topMargin=18 * mm,
        bottomMargin=20 * mm,
        title="SOC-QA Intelligence Plain-Language Audit Report",
        author="SOC-QA Intelligence",
    )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "TitleCustom", parent=styles["Heading1"], fontName="Helvetica-Bold",
        fontSize=19, leading=23, textColor=INK_DARK, spaceAfter=4,
    )
    subtitle_style = ParagraphStyle(
        "SubCustom", parent=styles["Normal"], fontName="Helvetica",
        fontSize=9.5, leading=13, textColor=INK_MUTED, spaceAfter=10,
    )
    h2_style = ParagraphStyle(
        "H2Custom", parent=styles["Heading2"], fontName="Helvetica-Bold",
        fontSize=12.5, leading=16, textColor=ORANGE_PRIMARY, spaceBefore=12, spaceAfter=6,
    )
    body_style = ParagraphStyle(
        "BodyCustom", parent=styles["Normal"], fontName="Helvetica",
        fontSize=9.5, leading=13.5, textColor=INK_DARK, spaceAfter=4,
    )
    bullet_style = ParagraphStyle(
        "BulletCustom", parent=body_style, leftIndent=12, firstLineIndent=-8, spaceAfter=4,
    )
    cell_style = ParagraphStyle(
        "CellCustom", parent=styles["Normal"], fontName="Helvetica",
        fontSize=8.3, leading=11, textColor=INK_DARK,
    )
    cell_bold = ParagraphStyle(
        "CellBold", parent=cell_style, fontName="Helvetica-Bold",
    )

    story: List[Any] = []
    s = data["summary"]

    # Header Block
    story.append(Paragraph("SOC-QA Intelligence — Plain-Language Audit Report", title_style))
    story.append(
        Paragraph(
            f"Generated: {escape(data['generated_at_utc'])}  |  Matching Engine: <b>{escape(data['matching_mode'].upper())}</b>  |  "
            f"Scope: {'Executive Summary + Full Case Appendix' if include_full_appendix else f'Executive Summary + Top {top_drifting_limit} Drifting Cases'}",
            subtitle_style,
        )
    )

    # KPI Summary Strip
    kpi_data = [
        [
            Paragraph("<b>OVERALL STQS v1.0</b>", cell_bold),
            Paragraph("<b>CASES ANALYZED</b>", cell_bold),
            Paragraph("<b>CONFORMANT</b>", cell_bold),
            Paragraph("<b>DRIFTED</b>", cell_bold),
            Paragraph("<b>DOCS SCORE</b>", cell_bold),
        ],
        [
            Paragraph(f"<font size=13 color='#EA580C'><b>{s['mean_stqs_index']}/100</b></font>", cell_bold),
            Paragraph(f"<font size=13><b>{s['total_cases']}</b></font>", cell_bold),
            Paragraph(f"<font size=13><b>{s['conformant_cases']} ({s['conformance_rate_pct']}%)</b></font>", cell_bold),
            Paragraph(f"<font size=13 color='#EA580C'><b>{s['drifted_cases']}</b></font>", cell_bold),
            Paragraph(f"<font size=13><b>{s['mean_documentation_quality']}/100</b></font>", cell_bold),
        ],
    ]
    kpi_tbl = Table(kpi_data, colWidths=[35 * mm, 33 * mm, 40 * mm, 32 * mm, 34 * mm])
    kpi_tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), ORANGE_SOFT_BG),
                ("BACKGROUND", (0, 1), (-1, 1), colors.white),
                ("BOX", (0, 0), (-1, -1), 0.8, ORANGE_BORDER),
                ("INNERGRID", (0, 0), (-1, -1), 0.4, BORDER_LIGHT),
                ("TOPPADDING", (0, 0), (-1, -1), 6),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
                ("LEFTPADDING", (0, 0), (-1, -1), 6),
                ("RIGHTPADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )
    story.append(kpi_tbl)
    story.append(Spacer(1, 6))

    # Section 1: Executive Summary
    story.append(Paragraph("1. Executive Summary (In Plain Terms)", h2_style))
    for b in data["verdict_bullets"]:
        story.append(Paragraph(f"&bull;  {escape(b)}", bullet_style))

    # Provenance mini-table if datasets exist
    if data["datasets"]:
        story.append(Spacer(1, 4))
        prov_rows = [[
            Paragraph("<b>Uploaded File</b>", cell_bold),
            Paragraph("<b>Records</b>", cell_bold),
            Paragraph("<b>SHA-256 Checksum (First 20 chars)</b>", cell_bold),
        ]]
        for d in data["datasets"][:5]:
            prov_rows.append([
                Paragraph(escape(str(d.get("original_filename") or d.get("name") or "")), cell_style),
                Paragraph(str(d.get("record_count") or 0), cell_style),
                Paragraph(escape(str(d.get("sha256_checksum") or "N/A")[:20] + "..."), cell_style),
            ])
        prov_tbl = Table(prov_rows, colWidths=[82 * mm, 24 * mm, 68 * mm])
        prov_tbl.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), ROW_ALT_BG),
                    ("BOX", (0, 0), (-1, -1), 0.5, BORDER_LIGHT),
                    ("INNERGRID", (0, 0), (-1, -1), 0.3, BORDER_LIGHT),
                    ("TOPPADDING", (0, 0), (-1, -1), 4),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                    ("LEFTPADDING", (0, 0), (-1, -1), 5),
                ]
            )
        )
        story.append(prov_tbl)

    # Section 2: What Went Missing
    story.append(Paragraph("2. What Went Missing", h2_style))
    for item in data["what_went_missing"]:
        story.append(Paragraph(f"&bull;  {escape(item)}", bullet_style))

    # Section 3: What Went Wrong
    story.append(Paragraph("3. What Went Wrong (Order, Drift & Review Flags)", h2_style))
    for item in data["what_went_wrong"]:
        story.append(Paragraph(f"&bull;  {escape(item)}", bullet_style))

    # Section 4: How to Fix It
    story.append(Paragraph("4. How to Fix It (Actionable Recommendations)", h2_style))
    for idx, rec in enumerate(data["recommendations"], start=1):
        story.append(Paragraph(f"<b>{idx}.</b>  {escape(rec)}", bullet_style))

    # Section 5: Top Drifting Cases
    story.append(
        Paragraph(
            f"5. Top Drifting Cases (Showing {len(data['top_drifting_cases'])} of {data['total_drifting_cases']} Drifting / Weak-Doc Cases)",
            h2_style,
        )
    )
    if data["top_drifting_cases"]:
        c_rows = [[
            Paragraph("<b>Case ID</b>", cell_bold),
            Paragraph("<b>Attack Type</b>", cell_bold),
            Paragraph("<b>STQS</b>", cell_bold),
            Paragraph("<b>What Went Wrong / Missing</b>", cell_bold),
        ]]
        for c in data["top_drifting_cases"]:
            c_rows.append([
                Paragraph(f"<b>{escape(c['case_id'])}</b>", cell_style),
                Paragraph(escape(c["attack_type"]), cell_style),
                Paragraph(f"<b>{c['stqs_index']}</b><br/>({escape(c['stqs_band'])})", cell_style),
                Paragraph(escape(c["plain_summary"]), cell_style),
            ])
        ctbl = Table(c_rows, colWidths=[30 * mm, 32 * mm, 20 * mm, 92 * mm], repeatRows=1)
        ctbl.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), ORANGE_PRIMARY),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, ROW_ALT_BG]),
                    ("BOX", (0, 0), (-1, -1), 0.6, ORANGE_BORDER),
                    ("INNERGRID", (0, 0), (-1, -1), 0.35, BORDER_LIGHT),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("TOPPADDING", (0, 0), (-1, -1), 4.5),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 4.5),
                    ("LEFTPADDING", (0, 0), (-1, -1), 5),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 5),
                ]
            )
        )
        # Override header cell text color cleanly via white Paragraph style
        white_hdr = ParagraphStyle("WhiteHdr", parent=cell_bold, textColor=colors.white)
        c_rows[0] = [
            Paragraph("<b>Case ID</b>", white_hdr),
            Paragraph("<b>Attack Type</b>", white_hdr),
            Paragraph("<b>STQS</b>", white_hdr),
            Paragraph("<b>What Went Wrong / Missing</b>", white_hdr),
        ]
        ctbl = Table(c_rows, colWidths=[30 * mm, 32 * mm, 20 * mm, 92 * mm], repeatRows=1)
        ctbl.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), ORANGE_PRIMARY),
                    ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, ROW_ALT_BG]),
                    ("BOX", (0, 0), (-1, -1), 0.6, ORANGE_BORDER),
                    ("INNERGRID", (0, 0), (-1, -1), 0.35, BORDER_LIGHT),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("TOPPADDING", (0, 0), (-1, -1), 4.5),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 4.5),
                    ("LEFTPADDING", (0, 0), (-1, -1), 5),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 5),
                ]
            )
        )
        story.append(ctbl)
    else:
        story.append(Paragraph("All analyzed cases were conformant with strong documentation.", body_style))

    # Optional Section 6: Full Case Appendix
    if include_full_appendix and data["all_cases"]:
        story.append(PageBreak())
        story.append(Paragraph(f"6. Full Case Appendix ({len(data['all_cases'])} Cases)", h2_style))
        white_hdr = ParagraphStyle("WhiteHdr2", parent=cell_bold, textColor=colors.white)
        app_rows = [[
            Paragraph("<b>Case ID</b>", white_hdr),
            Paragraph("<b>Attack</b>", white_hdr),
            Paragraph("<b>STQS</b>", white_hdr),
            Paragraph("<b>Status</b>", white_hdr),
            Paragraph("<b>Plain-Language Audit Note</b>", white_hdr),
        ]]
        for c in data["all_cases"]:
            app_rows.append([
                Paragraph(escape(c["case_id"]), cell_style),
                Paragraph(escape(c["attack_type"]), cell_style),
                Paragraph(f"{c['stqs_index']} ({escape(c['stqs_band'])})", cell_style),
                Paragraph("Pass" if c["is_conformant"] else "Drift", cell_bold),
                Paragraph(escape(c["plain_summary"]), cell_style),
            ])
        app_tbl = Table(app_rows, colWidths=[28 * mm, 28 * mm, 22 * mm, 14 * mm, 82 * mm], repeatRows=1)
        app_tbl.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), INK_DARK),
                    ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, ROW_ALT_BG]),
                    ("BOX", (0, 0), (-1, -1), 0.5, BORDER_LIGHT),
                    ("INNERGRID", (0, 0), (-1, -1), 0.3, BORDER_LIGHT),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("TOPPADDING", (0, 0), (-1, -1), 3.5),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 3.5),
                    ("LEFTPADDING", (0, 0), (-1, -1), 4),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 4),
                ]
            )
        )
        story.append(app_tbl)

    doc.build(story, onFirstPage=_page_chrome, onLaterPages=_page_chrome)
    return buf.getvalue(), data
