"""
Dynamic Unified Incident-Type Playbook Synthesizer (Zero Hardcoded Parameter Checks).

In Strict Mode, cases are evaluated strictly against individual verbatim institutional playbooks.
In Dynamic Mode, this module algorithmically synthesizes a Unified Incident-Type Consensus Playbook
for any incident type by combining:
  1. All semantically and taxonomically relevant verbatim institutional playbooks, AND
  2. Matching Reference Catalog models (domain, incident_type, highlighted_function objectives).

Design Principles (Zero Hardcoded Per-Incident Rules):
  - No hardcoded incident-type-to-playbook lookup maps.
  - No hardcoded keyword-to-phase tables: IR phase vocabulary centroids and canonical phase
    lifecycle ordering are learned directly from the loaded verbatim institutional playbooks.
  - Action-verb vocabulary for clause boundary detection is learned empirically from the
    leading tokens of verbatim playbook steps (zero hardcoded verb lists).
  - Cross-playbook steps are deduplicated via agglomerative semantic clustering (TF-IDF cosine +
    token Jaccard + sequence similarity), preserving every merged institutional step phrasing
    inside `permitted_alternatives` and full provenance (`source_playbooks`, `source_institutions`,
    `merged_from_steps`, `reference_catalog_ids`, `consensus_ratio`).
"""

from __future__ import annotations

import json
import math
import re
import statistics
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from backend.app.services.process_mining.dynamic_matcher import (
    compute_semantic_similarity,
    normalize_action_text,
    tokenize_with_synonyms,
)

_REPO_ROOT = Path(__file__).resolve().parents[4]
_INSTITUTIONAL_DIR = _REPO_ROOT / "research" / "institutional_playbooks" / "normalized"
_REFERENCE_CATALOG_PATH = _REPO_ROOT / "research" / "playbooks" / "expanded_scenario_pack_v1.0.json"

_CLAUSE_SPLIT_SEMI = re.compile(r"\s*;\s*")
_CLAUSE_SPLIT_COMMA = re.compile(r",\s+(?:and\s+)?|\s+and\s+", re.IGNORECASE)


def _slugify(text: str) -> str:
    cleaned = re.sub(r"[^a-z0-9]+", "_", (text or "").strip().lower()).strip("_")
    return cleaned or "general_incident_response"


def _humanize_slug(slug: str) -> str:
    acronyms = {
        "iam", "bec", "dos", "ddos", "dns", "api", "sql", "c2", "ot", "iot",
        "dlp", "mfa", "vpn", "ssh", "smb", "rdp", "ec2", "s3", "rds", "k8s",
        "ci", "cd", "pii", "ioc", "ad", "ir",
    }
    return " ".join(w.upper() if w in acronyms else w.capitalize() for w in slug.split("_") if w)


def _raw_tokens(text: str) -> List[str]:
    norm = normalize_action_text(text)
    return [t for t in norm.split() if len(t) > 1]


def _cosine_weighted(tokens_a: List[str], tokens_b: List[str], idf: Dict[str, float]) -> float:
    if not tokens_a or not tokens_b:
        return 0.0
    ca = Counter(tokens_a)
    cb = Counter(tokens_b)
    dot = 0.0
    na = 0.0
    nb = 0.0
    for k in set(ca.keys()) | set(cb.keys()):
        w = idf.get(k, 1.0)
        va = ca.get(k, 0.0) * w
        vb = cb.get(k, 0.0) * w
        dot += va * vb
        na += va * va
        nb += vb * vb
    if na <= 0.0 or nb <= 0.0:
        return 0.0
    return dot / (math.sqrt(na) * math.sqrt(nb))


class UnifiedPlaybookSynthesizer:
    """
    Data-driven synthesizer that learns IR phase vocabulary, phase lifecycle ordering,
    action-clause leading verbs, and corpus IDF directly from the loaded verbatim playbooks
    and reference catalog.
    """

    def __init__(
        self,
        institutional_dir: Optional[Path] = None,
        reference_catalog_path: Optional[Path] = None,
    ) -> None:
        self._institutional_dir = institutional_dir or _INSTITUTIONAL_DIR
        self._reference_catalog_path = reference_catalog_path or _REFERENCE_CATALOG_PATH
        self._playbooks: List[Dict[str, Any]] = []
        self._reference_catalog: List[Dict[str, Any]] = []
        self._corpus_idf: Dict[str, float] = {}
        self._phase_centroids: Dict[str, Dict[str, float]] = {}
        self._phase_order_scores: Dict[str, float] = {}
        self._learned_leading_verbs: set = set()
        self._cache: Dict[str, Dict[str, Any]] = {}
        self._loaded = False

    def reload(self) -> None:
        """Reloads corpora from disk and recomputes learned IDF, phase centroids, and phase ordering."""
        self._playbooks = []
        if self._institutional_dir.exists():
            for fp in sorted(self._institutional_dir.glob("*.json")):
                try:
                    data = json.loads(fp.read_text(encoding="utf-8"))
                    if data.get("playbook_id") and data.get("steps"):
                        self._playbooks.append(data)
                except Exception:
                    continue

        self._reference_catalog = []
        if self._reference_catalog_path.exists():
            try:
                raw_ref = json.loads(self._reference_catalog_path.read_text(encoding="utf-8"))
                if isinstance(raw_ref, list):
                    self._reference_catalog = raw_ref
            except Exception:
                self._reference_catalog = []

        self._learn_corpus_statistics()
        self._cache.clear()
        self._loaded = True

    def _ensure_loaded(self) -> None:
        if not self._loaded:
            self.reload()

    def _learn_corpus_statistics(self) -> None:
        """
        Learns purely from the loaded corpora:
          1. Corpus IDF across all verbatim playbook steps & reference catalog models.
          2. Empirical TF-IDF token centroids per IR phase from verbatim labeled steps.
          3. Empirical median relative lifecycle position per IR phase across verbatim playbooks.
          4. Empirical leading action tokens from verbatim playbook step names & reference clauses.
        """
        df: Counter = Counter()
        doc_count = 0
        phase_token_counts: Dict[str, Counter] = defaultdict(Counter)
        phase_positions: Dict[str, List[float]] = defaultdict(list)
        leading_toks: Counter = Counter()

        for pb in self._playbooks:
            steps = pb.get("steps", [])
            n_steps = max(len(steps), 1)
            pb_doc_tokens = set(
                tokenize_with_synonyms(
                    f"{pb.get('title', '')} {pb.get('scope', '')} {' '.join(pb.get('incident_type', []) if isinstance(pb.get('incident_type'), list) else [str(pb.get('incident_type', ''))])}"
                )
            )
            if pb_doc_tokens:
                doc_count += 1
                for t in pb_doc_tokens:
                    df[t] += 1

            for idx, st in enumerate(steps):
                phase = str(st.get("phase") or "analysis").strip().lower()
                rel_pos = idx / max(n_steps - 1, 1) if n_steps > 1 else 0.5
                phase_positions[phase].append(rel_pos)

                act_raw = str(st.get("activity") or st.get("step_name") or "").strip()
                # Strip leading "Step N:" prefix when harvesting leading action words
                act_clean = re.sub(r"^step\s*\d+\s*[:.-]\s*", "", act_raw, flags=re.IGNORECASE).strip()
                first_words = _raw_tokens(act_clean)
                if first_words:
                    leading_toks[first_words[0]] += 1

                st_text = f"{act_raw} {st.get('description') or ''}"
                toks = tokenize_with_synonyms(st_text)
                if toks:
                    doc_count += 1
                    for t in set(toks):
                        df[t] += 1
                    phase_token_counts[phase].update(toks)

        for ref in self._reference_catalog:
            hf = str(ref.get("highlighted_function") or "").strip()
            for part in _CLAUSE_SPLIT_SEMI.split(hf):
                fw = _raw_tokens(part)
                if fw:
                    leading_toks[fw[0]] += 1
            ref_text = f"{ref.get('title', '')} {ref.get('domain', '')} {ref.get('incident_type', '')} {hf}"
            toks = set(tokenize_with_synonyms(ref_text))
            if toks:
                doc_count += 1
                for t in toks:
                    df[t] += 1

        n_docs = max(doc_count, 1)
        self._corpus_idf = {
            tok: math.log((n_docs + 1.0) / (cnt + 1.0)) + 1.0
            for tok, cnt in df.items()
        }

        # Leading action words observed across the corpus (frequency >= 2)
        self._learned_leading_verbs = {tok for tok, cnt in leading_toks.items() if cnt >= 2}

        # Build normalized TF-IDF centroids for each phase observed in verbatim playbooks
        self._phase_centroids = {}
        for phase, counts in phase_token_counts.items():
            vec = {tok: cnt * self._corpus_idf.get(tok, 1.0) for tok, cnt in counts.items()}
            norm = math.sqrt(sum(v * v for v in vec.values()))
            if norm > 0:
                self._phase_centroids[phase] = {tok: val / norm for tok, val in vec.items()}

        # Learn empirical phase lifecycle order from median relative step position
        self._phase_order_scores = {}
        for phase, pos_list in phase_positions.items():
            self._phase_order_scores[phase] = round(float(statistics.median(pos_list)), 4)

    def infer_phase_from_corpus(self, text: str) -> str:
        """Assigns an IR phase purely via cosine similarity to corpus-learned phase centroids."""
        self._ensure_loaded()
        toks = tokenize_with_synonyms(text)
        if not toks or not self._phase_centroids:
            return "analysis"
        counts = Counter(toks)
        q_vec = {tok: cnt * self._corpus_idf.get(tok, 1.0) for tok, cnt in counts.items()}
        q_norm = math.sqrt(sum(v * v for v in q_vec.values()))
        if q_norm <= 0:
            return "analysis"

        best_phase = "analysis"
        best_sim = -1.0
        for phase, c_vec in self._phase_centroids.items():
            dot = sum((val / q_norm) * c_vec.get(tok, 0.0) for tok, val in q_vec.items())
            if dot > best_sim:
                best_sim = dot
                best_phase = phase
        return best_phase

    def _extract_reference_objectives(self, ref_models: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Grammatically decomposes `highlighted_function` sentences from matched Reference Catalog
        models into complete verb-headed action objectives (re-attaching noun-list items that do
        not start with a corpus-learned action verb) and classifies each objective's phase via
        corpus centroids.
        """
        objectives: List[Dict[str, Any]] = []
        seen_norm = set()

        for ref in ref_models:
            hf = (ref.get("highlighted_function") or "").strip().rstrip(".")
            if not hf:
                continue
            ref_id = ref.get("playbook_id", "REF-MODEL")
            ref_domain = ref.get("domain", "")

            raw_clauses: List[str] = []
            for semi_part in _CLAUSE_SPLIT_SEMI.split(hf):
                semi_part = semi_part.strip()
                if not semi_part:
                    continue
                # Split on comma / "and" only when the right-hand fragment starts with a corpus-learned action verb
                sub_parts = _CLAUSE_SPLIT_COMMA.split(semi_part)
                merged_clauses: List[str] = []
                for sp in sub_parts:
                    sp = sp.strip().strip(",")
                    if not sp:
                        continue
                    fw = _raw_tokens(sp)
                    starts_with_action = bool(fw and fw[0] in self._learned_leading_verbs and len(fw) >= 2)
                    if not merged_clauses:
                        merged_clauses.append(sp)
                    elif starts_with_action:
                        merged_clauses.append(sp)
                    else:
                        merged_clauses[-1] = f"{merged_clauses[-1]}, {sp}"
                raw_clauses.extend(merged_clauses)

            for clause in raw_clauses:
                clean = clause.strip().rstrip(",")
                if len(clean.split()) < 3:
                    continue
                norm_c = normalize_action_text(clean)
                if not norm_c or norm_c in seen_norm:
                    continue
                seen_norm.add(norm_c)
                title_case_act = clean[0].upper() + clean[1:]
                inferred_phase = self.infer_phase_from_corpus(f"{clean} {ref_domain}")
                rel_pos = self._phase_order_scores.get(inferred_phase, 0.5)
                objectives.append(
                    {
                        "activity": title_case_act,
                        "description": f"Reference model objective ({ref.get('title', ref_id)}): {clean}",
                        "phase": inferred_phase,
                        "mandatory": True,
                        "evidence_required": [],
                        "source_playbook_id": ref_id,
                        "source_institution": f"Reference Model ({ref_domain or 'Scenario Catalog'})",
                        "source_step_id": f"{ref_id}-OBJ-{len(objectives) + 1:02d}",
                        "rel_pos": rel_pos,
                        "is_reference_objective": True,
                        "reference_catalog_id": ref_id,
                    }
                )
        return objectives

    def _discover_reference_models(
        self,
        norm_incident: str,
        observed_text: str = "",
    ) -> List[Tuple[Dict[str, Any], float, str]]:
        """Dynamically discovers matching Reference Catalog models via exact & TF-IDF similarity."""
        query_str = f"{norm_incident.replace('_', ' ')} {observed_text}".strip()
        q_toks = tokenize_with_synonyms(query_str)
        raw_inc_toks = set(_raw_tokens(norm_incident.replace("_", " ")))

        exact_hits: List[Tuple[Dict[str, Any], float, str]] = []
        scored: List[Tuple[Dict[str, Any], float, str]] = []

        for ref in self._reference_catalog:
            ref_inc = _slugify(ref.get("incident_type", ""))
            if ref_inc == norm_incident:
                exact_hits.append((ref, 1.0, "exact_incident_type"))
                continue
            ref_text = f"{ref_inc.replace('_', ' ')} {ref.get('title', '')} {ref.get('domain', '')} {ref.get('highlighted_function', '')}"
            ref_toks = tokenize_with_synonyms(ref_text)
            cos = _cosine_weighted(q_toks, ref_toks, self._corpus_idf)
            sem = compute_semantic_similarity(
                norm_incident.replace("_", " "),
                f"{ref_inc.replace('_', ' ')} {ref.get('domain', '')}",
                idf=self._corpus_idf,
            )
            # Raw lexical overlap against incident_type + domain prevents synonym collapse from overshadowing exact domain names
            ref_raw_set = set(_raw_tokens(f"{ref_inc.replace('_', ' ')} {ref.get('domain', '')} {ref.get('title', '')}"))
            raw_overlap = (len(raw_inc_toks & ref_raw_set) / max(len(raw_inc_toks), 1)) if raw_inc_toks else 0.0
            sim = round(0.40 * cos + 0.30 * sem + 0.30 * raw_overlap, 4)
            if sim > 0.0:
                scored.append((ref, sim, "semantic_reference_match"))

        scored.sort(key=lambda x: x[1], reverse=True)
        if exact_hits:
            top_extra = [x for x in scored[:2] if x[1] >= 0.48]
            return (exact_hits + top_extra)[:3]

        if not scored:
            return []
        top_score = scored[0][1]
        adaptive_cut = max(0.24, top_score * 0.78)
        selected = [x for x in scored if x[1] >= adaptive_cut][:3]
        return selected if selected else scored[:1]

    def _discover_contributing_playbooks(
        self,
        norm_incident: str,
        ref_models: List[Tuple[Dict[str, Any], float, str]],
        observed_text: str = "",
    ) -> List[Tuple[Dict[str, Any], float, str]]:
        """
        Dynamically discovers all contributing verbatim institutional playbooks for an incident type
        using taxonomic tag matching + corpus-weighted TF-IDF similarity (zero hardcoded maps).
        """
        ref_context = " ".join(
            f"{r.get('domain', '')} {r.get('title', '')} {r.get('highlighted_function', '')}"
            for r, _, _ in ref_models
        )
        enriched_query = f"{norm_incident.replace('_', ' ')} {ref_context} {observed_text}".strip()
        q_toks = tokenize_with_synonyms(enriched_query)
        inc_toks = set(tokenize_with_synonyms(norm_incident.replace("_", " ")))

        exact_hits: List[Tuple[Dict[str, Any], float, str]] = []
        semantic_candidates: List[Tuple[Dict[str, Any], float, str]] = []

        for pb in self._playbooks:
            raw_itypes = pb.get("incident_type", [])
            itypes = [_slugify(t) for t in (raw_itypes if isinstance(raw_itypes, list) else [raw_itypes])]
            if norm_incident in itypes:
                exact_hits.append((pb, 1.0, "exact_incident_type_tag"))
                continue

            pb_tags_text = " ".join(t.replace("_", " ") for t in itypes)
            step_names_text = " ".join((s.get("activity") or s.get("step_name") or "") for s in pb.get("steps", [])[:12])
            pb_full_text = f"{pb_tags_text} {pb.get('title', '')} {pb.get('scope', '')} {step_names_text}"
            pb_toks = tokenize_with_synonyms(pb_full_text)

            cos_full = _cosine_weighted(q_toks, pb_toks, self._corpus_idf)
            tag_sim = max(
                (compute_semantic_similarity(norm_incident.replace("_", " "), t.replace("_", " "), idf=self._corpus_idf) for t in itypes),
                default=0.0,
            )
            token_overlap = (
                len(inc_toks & set(tokenize_with_synonyms(pb_tags_text + " " + pb.get("title", ""))))
                / max(len(inc_toks), 1)
            ) if inc_toks else 0.0

            combined = round(0.45 * cos_full + 0.35 * tag_sim + 0.20 * token_overlap, 4)
            semantic_candidates.append((pb, combined, "semantic_corpus_match"))

        semantic_candidates.sort(key=lambda x: x[1], reverse=True)

        if exact_hits:
            strong_neighbours = [x for x in semantic_candidates if x[1] >= 0.42][:2]
            return exact_hits + strong_neighbours

        if not semantic_candidates:
            return []

        top_sc = semantic_candidates[0][1]
        adaptive_cut = max(0.20, top_sc * 0.72)
        selected = [x for x in semantic_candidates if x[1] >= adaptive_cut][:4]
        return selected if selected else semantic_candidates[:2]

    def synthesize_unified_playbook(
        self,
        incident_type: str,
        observed_activities: Optional[List[str]] = None,
        max_unified_steps: int = 6,
    ) -> Dict[str, Any]:
        """
        Synthesizes a Unified Incident-Type Consensus Playbook combining all relevant
        verbatim institutional playbooks and matching Reference Catalog models.
        """
        self._ensure_loaded()
        norm_incident = _slugify(incident_type)
        obs_text = " ".join(a for a in (observed_activities or [])[:10] if a).strip()

        cache_key = f"{norm_incident}::{max_unified_steps}"
        if not obs_text and cache_key in self._cache:
            return self._cache[cache_key]

        # 1. Discover matching Reference Catalog models & contributing verbatim playbooks
        ref_matches = self._discover_reference_models(norm_incident, obs_text)
        pb_matches = self._discover_contributing_playbooks(norm_incident, ref_matches, obs_text)

        # 2. Collect raw step candidates from all contributing verbatim playbooks
        raw_steps: List[Dict[str, Any]] = []
        contributing_institutions_set = set()
        for pb, sim_sc, reason in pb_matches:
            inst = pb.get("institution", "Unknown Institution")
            contributing_institutions_set.add(inst)
            steps = pb.get("steps", [])
            n_st = max(len(steps), 1)
            for idx, st in enumerate(steps):
                act = (st.get("activity") or st.get("step_name") or st.get("step_id") or "").strip()
                if not act:
                    continue
                phase = str(st.get("phase") or "").strip().lower()
                if not phase or phase not in self._phase_order_scores:
                    phase = self.infer_phase_from_corpus(f"{act} {st.get('description', '')}")
                raw_steps.append(
                    {
                        "activity": act,
                        "description": (st.get("description") or "").strip(),
                        "phase": phase,
                        "mandatory": bool(st.get("mandatory", True)) if "mandatory" in st else (st.get("mandatory_status", "mandatory") == "mandatory"),
                        "mandatory_status": st.get("mandatory_status") or ("mandatory" if st.get("mandatory", True) else "conditional"),
                        "evidence_required": list(st.get("evidence_required") or []),
                        "source_playbook_id": pb["playbook_id"],
                        "source_institution": inst,
                        "source_step_id": st.get("step_id", f"{pb['playbook_id']}-S{idx+1}"),
                        "rel_pos": idx / max(n_st - 1, 1) if n_st > 1 else 0.5,
                        "is_reference_objective": False,
                        "reference_catalog_id": None,
                    }
                )

        # 3. Extract Reference Model action objectives
        ref_objectives = self._extract_reference_objectives([r for r, _, _ in ref_matches])
        all_candidates = raw_steps + ref_objectives

        # 4. Condensed Phase-Consolidated SOC-QA Proprietary Standard Synthesis
        #    Instead of concatenating every agency's steps into a bloated union, condense all
        #    contributing playbooks + Reference Catalog objectives into one elaborate, vendor-agnostic
        #    SOC-QA Standard checking stage per active IR lifecycle phase (zero hardcoded rules).
        phase_groups: Dict[str, List[Dict[str, Any]]] = {}
        for cand in all_candidates:
            ph = cand["phase"]
            phase_groups.setdefault(ph, []).append(cand)

        clusters: List[Dict[str, Any]] = []
        for ph, members in phase_groups.items():
            verb_m = [m for m in members if not m["is_reference_objective"]]
            rep = verb_m[0] if verb_m else members[0]
            clusters.append(
                {
                    "phase": ph,
                    "rep_activity": rep["activity"],
                    "rep_is_ref": rep["is_reference_objective"],
                    "members": members,
                }
            )

        # Ensure sparse incident types still yield at least 4 distinct canonical stages when >=4 raw candidates exist
        min_stages = min(4, len(all_candidates))
        while len(clusters) < min_stages:
            largest = max(clusters, key=lambda c: len(c["members"]))
            if len(largest["members"]) < 2:
                break
            mems = sorted(largest["members"], key=lambda m: m["rel_pos"])
            mid = len(mems) // 2
            left_m, right_m = mems[:mid], mems[mid:]
            largest["members"] = left_m
            largest["rep_activity"] = left_m[0]["activity"]
            clusters.append(
                {
                    "phase": largest["phase"],
                    "rep_activity": right_m[0]["activity"],
                    "rep_is_ref": right_m[0]["is_reference_objective"],
                    "members": right_m,
                }
            )

        # Condense micro-phases into a crisp 5-6 stage proprietary SOC-QA Standard Playbook
        # by merging the smallest micro-phase into its semantically & temporally closest neighbour phase
        while len(clusters) > max_unified_steps:
            clusters.sort(key=lambda c: len(c["members"]))
            smallest = clusters.pop(0)
            sm_pos = self._phase_order_scores.get(smallest["phase"], 0.5)
            sm_cvec = self._phase_centroids.get(smallest["phase"], {})

            def _merge_affinity(c):
                c_pos = self._phase_order_scores.get(c["phase"], 0.5)
                c_vec = self._phase_centroids.get(c["phase"], {})
                dot = sum(v * c_vec.get(k, 0.0) for k, v in sm_cvec.items()) if (sm_cvec and c_vec) else 0.0
                prox = 1.0 - min(abs(c_pos - sm_pos), 1.0)
                return 0.55 * prox + 0.45 * dot

            target = max(clusters, key=_merge_affinity)
            target["members"].extend(smallest["members"])

        # 6. Finalize each condensed SOC-QA Standard stage (medoid, elaborate spec, consensus mandatory)
        total_inst_count = max(len(contributing_institutions_set), 1)
        total_pb_count = max(len(pb_matches), 1)
        finalized_clusters = []
        for cl in clusters:
            members = cl["members"]
            verbatim_members = [m for m in members if not m["is_reference_objective"]]
            pool = verbatim_members if verbatim_members else members

            if len(pool) == 1:
                medoid = pool[0]
            else:
                best_m = pool[0]
                best_avg = -1.0
                for m in pool[:10]:
                    avg_s = sum(
                        compute_semantic_similarity(m["activity"], other["activity"], idf=self._corpus_idf)
                        for other in pool[:10]
                    ) / min(len(pool), 10)
                    if avg_s > best_avg:
                        best_avg = avg_s
                        best_m = m
                medoid = best_m

            src_pbs = sorted({m["source_playbook_id"] for m in members if not m["is_reference_objective"]})
            src_insts = sorted({m["source_institution"] for m in members if not m["is_reference_objective"]})
            ref_ids = sorted({m["reference_catalog_id"] for m in members if m.get("reference_catalog_id")})

            alts = []
            seen_alt = {normalize_action_text(medoid["activity"])}
            for m in members:
                na = normalize_action_text(m["activity"])
                if na and na not in seen_alt:
                    seen_alt.add(na)
                    alts.append(m["activity"])

            ev_reqs = sorted({ev for m in members for ev in (m.get("evidence_required") or []) if ev})
            med_rel_pos = float(statistics.median([m["rel_pos"] for m in members]))
            phase_rank = self._phase_order_scores.get(cl["phase"], 0.5)
            consensus_ratio = round(len(src_insts) / total_inst_count, 3) if src_insts else 0.0
            pb_coverage = len(src_pbs) / total_pb_count

            # Only cross-institutional consensus stages are mandatory; single-vendor outliers stay optional/recommended
            any_mandatory = any(m.get("mandatory", False) for m in members)
            if total_pb_count >= 2:
                is_core_consensus = (len(src_pbs) >= 2 and pb_coverage >= 0.45) or (consensus_ratio >= 0.50)
                mand_status = "mandatory" if (any_mandatory and is_core_consensus) else "conditional"
            else:
                mand_status = "mandatory" if any_mandatory else "conditional"

            # Build elaborate proprietary SOC-QA standard description summarizing cross-agency & reference objectives
            phase_label = _humanize_slug(cl["phase"])
            sample_clauses = [medoid["activity"]] + alts[:3]
            elaborate_desc = (
                f"SOC-QA Standard {phase_label} Stage (synthesised across {len(src_pbs)} playbook(s)"
                + (f" and {len(ref_ids)} reference model(s)" if ref_ids else "")
                + f"): {'; '.join(sample_clauses)}."
            )

            finalized_clusters.append(
                {
                    "_sort_key": (phase_rank, med_rel_pos),
                    "activity": f"{phase_label}: {medoid['activity']}",
                    "step_name": f"{phase_label}: {medoid['activity']}",
                    "description": elaborate_desc,
                    "phase": cl["phase"],
                    "mandatory": mand_status == "mandatory",
                    "mandatory_status": mand_status,
                    "evidence_required": ev_reqs,
                    "permitted_alternatives": [medoid["activity"]] + alts,
                    "consensus_ratio": consensus_ratio,
                    "source_playbooks": src_pbs,
                    "source_institutions": src_insts,
                    "reference_catalog_ids": ref_ids,
                    "merged_from_steps": [
                        {
                            "playbook_id": m["source_playbook_id"],
                            "institution": m["source_institution"],
                            "step_id": m["source_step_id"],
                            "activity": m["activity"],
                            "is_reference_objective": m["is_reference_objective"],
                        }
                        for m in members
                    ],
                }
            )

        # Guarantee at least 1 mandatory stage if all phases had split coverage
        if finalized_clusters and not any(fc["mandatory"] for fc in finalized_clusters):
            top_fc = max(finalized_clusters, key=lambda x: len(x["source_playbooks"]))
            top_fc["mandatory"] = True
            top_fc["mandatory_status"] = "mandatory"

        finalized_clusters.sort(key=lambda x: x["_sort_key"])

        slug_tag = re.sub(r"[^A-Z0-9]+", "", norm_incident.upper())[:8] or "INC"
        unified_steps: List[Dict[str, Any]] = []
        for idx, fc in enumerate(finalized_clusters, start=1):
            fc.pop("_sort_key", None)
            fc["step_id"] = f"UNI-{slug_tag}-{idx:02d}"
            fc["step_order"] = idx
            unified_steps.append(fc)

        sorted_insts = sorted(contributing_institutions_set)
        primary_domain = ref_matches[0][0].get("domain", "") if ref_matches else ""
        human_inc = _humanize_slug(norm_incident)
        title = (
            f"Unified {human_inc} Playbook ({primary_domain})"
            if primary_domain
            else f"Unified {human_inc} Consensus Playbook"
        )
        inst_summary = ", ".join(sorted_insts[:4]) + (f" +{len(sorted_insts) - 4} more" if len(sorted_insts) > 4 else "")
        if ref_matches:
            inst_summary = f"{inst_summary} + Reference Model" if inst_summary else "Reference Model"

        learned_order = [
            ph for ph, _ in sorted(self._phase_order_scores.items(), key=lambda kv: kv[1])
        ]

        result = {
            "playbook_id": f"UNIFIED-{norm_incident.upper()}",
            "playbook_version_id": f"UNIFIED-{norm_incident.upper()}@dynamic",
            "version": "dynamic",
            "is_unified_dynamic_playbook": True,
            "incident_type": norm_incident,
            "title": title,
            "institution": f"Unified Consensus ({inst_summary})",
            "domain": primary_domain or "Cross-Institutional SOC Operations",
            "contributing_playbooks": [
                {
                    "playbook_id": pb["playbook_id"],
                    "title": pb.get("title", pb["playbook_id"]),
                    "institution": pb.get("institution", "Unknown"),
                    "match_reason": reason,
                    "similarity": sim_sc,
                }
                for pb, sim_sc, reason in pb_matches
            ],
            "contributing_institutions": sorted_insts,
            "reference_models_used": [
                {
                    "playbook_id": ref.get("playbook_id"),
                    "title": ref.get("title"),
                    "domain": ref.get("domain"),
                    "incident_type": ref.get("incident_type"),
                    "highlighted_function": ref.get("highlighted_function"),
                    "similarity": sim_sc,
                    "match_reason": reason,
                }
                for ref, sim_sc, reason in ref_matches
            ],
            "synthesis_metadata": {
                "algorithm": "corpus_tfidf_agglomerative_consensus_v1",
                "zero_hardcoded_incident_rules": True,
                "raw_verbatim_steps_considered": len(raw_steps),
                "reference_objectives_extracted": len(ref_objectives),
                "unified_step_count": len(unified_steps),
                "phases_covered": sorted({s["phase"] for s in unified_steps}, key=lambda p: self._phase_order_scores.get(p, 0.5)),
                "learned_phase_order": learned_order,
            },
            "steps": unified_steps,
        }

        if not obs_text:
            self._cache[cache_key] = result
        return result


unified_playbook_synthesizer = UnifiedPlaybookSynthesizer()
