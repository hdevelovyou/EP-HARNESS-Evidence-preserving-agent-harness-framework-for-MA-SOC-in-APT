import json
import math
import re
from pathlib import Path

from src.domain_pack import load_domain_pack


_TTP_PATTERN = re.compile(r"\bT\d{4}(?:\.\d{3})?\b", re.IGNORECASE)
_TOKEN_PATTERN = re.compile(r"[a-z0-9]{3,}", re.IGNORECASE)
_CODE_SPAN_PATTERN = re.compile(r"<code>([^<]+)</code>|`([^`]+)`", re.IGNORECASE)


class TTPRelationsGraph:
    """Lightweight MITRE ATT&CK technique relation graph built from the local dataset."""

    def __init__(self, dataset_path=None, domain_pack=None):
        default_path = Path(__file__).resolve().parent.parent / "data" / "mitre_attack_dataset.json"
        self.dataset_path = Path(dataset_path or default_path)

        pack = domain_pack if isinstance(domain_pack, dict) else load_domain_pack()
        graph_config = pack.get("ttp_relations_graph", {})

        self.stopwords = {
            str(word).lower() for word in graph_config.get("stopwords", []) if word
        } | {
            "http", "https", "attack", "mitre", "org", "citation", "software",
            "techniques", "technique", "windows", "linux", "macos", "process",
            "processes", "file", "files", "command", "commands", "user", "users",
            "system", "systems", "data", "information", "network", "activity",
            "behavior", "observed", "evidence", "task", "verified", "supported",
            "partially", "finding", "findings", "summary", "event", "events",
            # Pure telemetry/report schema meta-words (safe from blinding security semantics)
            "guid", "processguid", "parentprocessguid", "logonguid", "logonid",
            "eventid", "eventrecordid", "utctime", "timestamp", "cmdline",
            "verdict", "rationale", "confidence", "high", "medium", "low",
            "attacker", "benign", "suspicious", "malicious", "unknown",
            "confirmed", "inferred", "exe", "txt",
        }
        self.thresholds = dict(graph_config.get("thresholds", {}))
        self.weights = dict(graph_config.get("weights", {}))
        self.evidence_hypothesis_rules = [
            rule for rule in graph_config.get("evidence_hypothesis_rules", []) if isinstance(rule, dict)
        ]

        self.children_by_parent = {}
        self.token_idf = {}
        self.techniques = self._load_techniques()

    def extract_ttps(self, text):
        return sorted({match.upper() for match in _TTP_PATTERN.findall(str(text or ""))})

    def build_context(self, seed_text, max_seeds=None, max_neighbors_per_seed=None):
        max_seeds = int(
            max_seeds
            if max_seeds is not None
            else self.thresholds.get("max_seeds", 30)
        )
        max_neighbors_per_seed = int(
            max_neighbors_per_seed
            if max_neighbors_per_seed is not None
            else max(int(self.thresholds.get("max_neighbors_per_seed", 10)), 12)
        )

        seeds = [
            technique_id
            for technique_id in self.extract_ttps(seed_text)
            if technique_id in self.techniques
        ][:max_seeds]
        seed_entries = []
        for seed_id in seeds:
            technique = self.techniques[seed_id]
            neighbors = self.neighbors(
                seed_id,
                limit=max_neighbors_per_seed,
                seed_text=seed_text,
            )
            seed_entries.append({
                "seed": self._public_technique(technique),
                "candidate_relations": neighbors,
            })

        return {
            "policy": (
                "Use graph neighbors and evidence-gated hypotheses as controlled MITRE ATT&CK reasoning guidance. "
                "1) Parent-to-Subtechnique Decomposition: Never stop at a bare parent Technique ID (e.g., Txxxx) when "
                "specific sub-techniques (Txxxx.xxx) exist and align with facets of the evidence; decompose every parent "
                "seed into all supported sub-techniques and avoid asserting the bare parent in the final table. "
                "2) Sibling & Corroborated Sub-technique Expansion: Do not apply a winner-takes-all filter that keeps only "
                "one dominant sub-technique per family. When a primary technique is confirmed, promote all sibling or child "
                "sub-techniques (`parent_to_subtechnique`, `sibling_subtechnique`, and dynamic MITRE corpus hypotheses) that "
                "have corroborating artifact, path, process, DLL, script, or command-line indicators in the evidence "
                "(assigning Medium confidence when corroborated by contextual artifacts rather than discarding them as Weak). "
                "3) Mechanical Prerequisite Subsumption & Sub-technique Boundary Precision: Do not overclaim separate "
                "Persistence/Service/Account TTPs for low-level mechanical setup steps whose sole purpose in the same "
                "command chain is to trigger another primary technique (e.g., setting a non-Run-Key environment variable "
                "is not T1547.001; starting an existing OS service to load a hijacked System32 DLL is part of T1574.001, "
                "not T1543.003; `net localgroup` is T1069.001, not T1087.001), and verify exact sub-technique boundaries "
                "(e.g., T1574.001 System32 DLL search-order hijacking vs. T1574.002 side-loading)."
            ),
            "source": str(self.dataset_path),
            "seed_ttps": seeds,
            "evidence_hypotheses": self._evidence_hypotheses(seed_text),
            "relations": seed_entries,
        }

    def to_prompt_context(self, graph_context):
        if not graph_context.get("relations") and not graph_context.get("evidence_hypotheses"):
            return (
                "No MITRE ATT&CK graph seeds were available from verified hunter findings. "
                "Do not expand TTPs without observed behavior."
            )

        lines = [
            "MITRE ATT&CK Relations Graph Context",
            graph_context.get("policy", ""),
        ]
        hypotheses = graph_context.get("evidence_hypotheses", [])
        if hypotheses:
            lines.append("Evidence-gated TTP hypothesis promotion checklist:")
            for item in hypotheses:
                matched_preview = ", ".join(item.get("matched_terms", [])[:6])
                matched_note = f" | matched_terms=[{matched_preview}]" if matched_preview else ""
                lines.append(
                    "- {id} {name} | source={source} | confidence_hint={confidence_hint}{matched_note} | evidence={evidence} | promotion_rule={promotion_rule}".format(
                        id=item.get("id", ""),
                        name=item.get("name", ""),
                        source=item.get("source", "evidence_pattern"),
                        confidence_hint=item.get("confidence_hint", ""),
                        matched_note=matched_note,
                        evidence=item.get("evidence", ""),
                        promotion_rule=item.get("promotion_rule", ""),
                    )
                )
            lines.append(
                "For each checklist item, decide Promote/Reject/Weak. Promote both directly confirmed techniques (High confidence) "
                "and corroborated child/sibling sub-techniques supported by contextual artifacts/paths/commands (Medium confidence). "
                "All Promoted items must appear in the final MITRE ATT&CK Mapping table; only truly unsupported items should be marked Reject/Weak."
            )
        for entry in graph_context.get("relations", []):
            seed = entry.get("seed", {})
            seed_id = seed.get("id", "")
            has_children = bool(self.children_by_parent.get(seed_id))
            parent_warning = (
                " [PARENT SEED - MUST DECOMPOSE TO SUPPORTED SUB-TECHNIQUES Txxxx.xxx]"
                if has_children and not seed.get("is_subtechnique")
                else ""
            )
            lines.append(
                f"- Seed {seed_id} {seed.get('name')} "
                f"[tactics: {', '.join(seed.get('tactics', [])) or 'unknown'}]{parent_warning}"
            )
            for relation in entry.get("candidate_relations", []):
                lines.append(
                    "  -> {id} {name} | relation={relation_type} | weight={weight:.2f} | reason={reason}".format(
                        id=relation.get("id", ""),
                        name=relation.get("name", ""),
                        relation_type=relation.get("relation_type", ""),
                        weight=float(relation.get("weight", 0.0)),
                        reason=relation.get("reason", ""),
                    )
                )
        return "\n".join(lines)

    def _evidence_hypotheses(self, seed_text):
        lowered_text = str(seed_text or "").lower()
        evidence_tokens = self._tokens(lowered_text)
        hypotheses = []
        seen = set()
        high_conf_min = int(self.thresholds.get("high_confidence_min_matched_terms", 2))
        max_preview = int(self.thresholds.get("max_matched_terms_preview", 8))

        # 1. Domain-pack rules with automatic Parent-to-Subtechnique resolution over MITRE dataset
        for rule in self.evidence_hypothesis_rules:
            rule_id = str(rule.get("id", "")).upper()
            matched_terms = [
                term
                for term in rule.get("terms_any", ())
                if str(term).lower() in lowered_text
            ]
            if not matched_terms:
                continue
            technique = self.techniques.get(rule_id)
            if not technique:
                continue

            child_ids = self.children_by_parent.get(rule_id, [])
            if child_ids and not technique.get("is_subtechnique"):
                # Automatically decompose bare parent rule into evidence-matching MITRE sub-techniques
                scored_children = []
                for child_id in child_ids:
                    child = self.techniques.get(child_id)
                    if not child:
                        continue
                    alignment = self._score_evidence_alignment(child, evidence_tokens, lowered_text)
                    if alignment["raw_score"] >= 2.0 or alignment["name_hits"] or alignment["code_hits"]:
                        scored_children.append((alignment["raw_score"], child_id, child, alignment))
                scored_children.sort(key=lambda item: (-item[0], item[1]))
                if scored_children:
                    for _, child_id, child, alignment in scored_children[:3]:
                        if child_id in seen:
                            continue
                        seen.add(child_id)
                        combined_terms = list(dict.fromkeys(matched_terms + alignment["matched_terms"]))[:max_preview]
                        hypotheses.append({
                            **self._public_technique(child),
                            "evidence": f"{rule.get('evidence', '')} (resolved from parent {rule_id} to exact sub-technique {child_id}: {child.get('name', '')})",
                            "matched_terms": combined_terms,
                            "promotion_rule": (
                                f"Promote {child_id} ({child.get('name', '')}) instead of bare parent {rule_id} when evidence "
                                f"corroborates this sub-technique ({', '.join(combined_terms[:5])}). Promote multiple {rule_id}.xxx "
                                "sub-techniques simultaneously if distinct proxy/behavior facets are present."
                            ),
                            "confidence_hint": "high" if len(combined_terms) >= high_conf_min else "medium",
                            "source": "parent_decomposed_rule",
                        })
                    continue

            if rule_id in seen:
                continue
            seen.add(rule_id)
            hypotheses.append({
                **self._public_technique(technique),
                "evidence": rule.get("evidence", ""),
                "matched_terms": matched_terms[:max_preview],
                "promotion_rule": rule.get("promotion_rule", ""),
                "confidence_hint": "high" if len(matched_terms) >= high_conf_min else "medium",
                "source": "evidence_pattern",
            })

        # 2. Dynamic Seed-Family Sub-technique Expansion (Parent -> Child & Sibling sweep from MITRE dataset)
        seed_ttps = [tid for tid in self.extract_ttps(seed_text) if tid in self.techniques]
        seed_families = set()
        for tid in seed_ttps:
            tech = self.techniques[tid]
            parent_id = tech["parent_id"] if tech["is_subtechnique"] else tid
            if parent_id and self.children_by_parent.get(parent_id):
                seed_families.add(parent_id)

        family_candidates = []
        for parent_id in sorted(seed_families):
            for child_id in self.children_by_parent.get(parent_id, []):
                if child_id in seen:
                    continue
                child = self.techniques.get(child_id)
                if not child:
                    continue
                alignment = self._score_evidence_alignment(child, evidence_tokens, lowered_text)
                if (
                    alignment["raw_score"] >= 3.8
                    and (alignment["name_hits"] or alignment["code_hits"] or len(alignment["matched_terms"]) >= 2)
                ):
                    family_candidates.append((alignment["raw_score"], child_id, child, parent_id, alignment))

        family_candidates.sort(key=lambda item: (-item[0], item[1]))
        for _, child_id, child, parent_id, alignment in family_candidates[:8]:
            if child_id in seen:
                continue
            seen.add(child_id)
            terms = alignment["matched_terms"][:max_preview]
            hypotheses.append({
                **self._public_technique(child),
                "evidence": f"MITRE family {parent_id} sub-technique alignment in incident evidence ({', '.join(terms[:5])})",
                "matched_terms": terms,
                "promotion_rule": (
                    f"Promote {child_id} ({child.get('name', '')}) when verified findings or extracted artifacts "
                    f"corroborate {', '.join(terms[:5])} alongside family {parent_id} activity."
                ),
                "confidence_hint": "high" if alignment["raw_score"] >= 7.0 else "medium",
                "source": "dynamic_mitre_family_expansion",
            })

        # 3. Dynamic Whole-Corpus MITRE Sub-technique Retrieval (Scenario-agnostic IDF + Peak-IDF Concept Anchor)
        corpus_candidates = []
        for candidate_id, candidate in self.techniques.items():
            if candidate_id in seen or candidate_id in seed_ttps:
                continue
            # Prefer specific sub-techniques or leaf parent techniques without children
            if not candidate["is_subtechnique"] and self.children_by_parent.get(candidate_id):
                continue
            alignment = self._score_evidence_alignment(candidate, evidence_tokens, lowered_text)
            if (
                alignment["raw_score"] >= 6.2
                and alignment["anchor_hit"]
                and (alignment["name_hits"] or alignment["code_hits"])
                and len(alignment["matched_terms"]) >= 2
            ):
                corpus_candidates.append((alignment["raw_score"], candidate_id, candidate, alignment))

        corpus_candidates.sort(key=lambda item: (-item[0], item[1]))
        for _, candidate_id, candidate, alignment in corpus_candidates[:8]:
            if candidate_id in seen:
                continue
            seen.add(candidate_id)
            terms = alignment["matched_terms"][:max_preview]
            hypotheses.append({
                **self._public_technique(candidate),
                "evidence": f"Dynamic MITRE ATT&CK corpus match on observed behavior/artifacts ({', '.join(terms[:5])})",
                "matched_terms": terms,
                "promotion_rule": (
                    f"Promote {candidate_id} ({candidate.get('name', '')}) if observed process, file/directory path, "
                    f"DLL, command, or network behavior corroborates {', '.join(terms[:5])}."
                ),
                "confidence_hint": "high" if alignment["raw_score"] >= 9.0 else "medium",
                "source": "dynamic_mitre_corpus",
            })

        return hypotheses

    def neighbors(self, technique_id, limit=None, seed_text=None):
        if limit is None:
            limit = int(self.thresholds.get("default_neighbor_limit", 8))
        technique_id = str(technique_id or "").upper()
        source = self.techniques.get(technique_id)
        if not source:
            return []

        lowered_evidence = str(seed_text or "").lower()
        evidence_tokens = self._tokens(lowered_evidence) if lowered_evidence else None

        scored = []
        for candidate_id, candidate in self.techniques.items():
            if candidate_id == technique_id:
                continue
            relation = self._relation(
                source,
                candidate,
                evidence_tokens=evidence_tokens,
                lowered_evidence=lowered_evidence,
            )
            if relation["weight"] <= 0:
                continue
            scored.append((relation["weight"], candidate_id, candidate, relation))

        scored.sort(key=lambda item: (-item[0], item[1]))
        return [
            {
                **self._public_technique(candidate),
                "relation_type": relation["relation_type"],
                "weight": round(weight, 4),
                "reason": relation["reason"],
            }
            for weight, _, candidate, relation in scored[:limit]
        ]

    def relation_supported(self, source_ids, target_id, min_weight=None):
        if min_weight is None:
            min_weight = float(self.thresholds.get("min_relation_weight", 0.35))
        target_id = str(target_id or "").upper()
        target = self.techniques.get(target_id)
        if not target:
            return False
        for source_id in source_ids:
            source = self.techniques.get(str(source_id or "").upper())
            if not source or source["id"] == target["id"]:
                continue
            if self._relation(source, target)["weight"] >= min_weight:
                return True
        return False

    def _load_techniques(self):
        if not self.dataset_path.exists():
            return {}
        with open(self.dataset_path, "r", encoding="utf-8") as handle:
            raw_items = json.load(handle)

        techniques = {}
        children_by_parent = {}
        doc_freq = {}

        for item in raw_items if isinstance(raw_items, list) else []:
            technique_id = str(item.get("id", "")).upper()
            if not _TTP_PATTERN.fullmatch(technique_id):
                continue
            text = str(item.get("text", ""))
            name = str(item.get("name", ""))
            tactics = [str(value).lower() for value in item.get("tactics", []) if value]
            platforms = [str(value).lower() for value in item.get("platforms", []) if value]
            is_sub = bool(item.get("is_subtechnique")) or ("." in technique_id)
            parent_id = technique_id.split(".", 1)[0] if "." in technique_id else ""

            name_tokens = self._tokens(name)
            code_spans = [
                match.group(1) or match.group(2)
                for match in _CODE_SPAN_PATTERN.finditer(text)
            ]
            code_tokens = self._tokens(" ".join(code_spans))
            all_tokens = self._tokens(f"{technique_id} {name} {text}")

            techniques[technique_id] = {
                "id": technique_id,
                "name": name,
                "tactics": tactics,
                "platforms": platforms,
                "text": text,
                "is_subtechnique": is_sub,
                "parent_id": parent_id,
                "name_tokens": name_tokens,
                "code_tokens": code_tokens,
                "tokens": all_tokens,
            }
            if parent_id:
                children_by_parent.setdefault(parent_id, []).append(technique_id)
            for token in all_tokens:
                doc_freq[token] = doc_freq.get(token, 0) + 1

        total_docs = max(len(techniques), 1)
        self.children_by_parent = {
            parent: sorted(children) for parent, children in children_by_parent.items()
        }
        self.token_idf = {
            token: math.log(1.0 + (total_docs / (1.0 + freq)))
            for token, freq in doc_freq.items()
        }
        return techniques

    def _score_evidence_alignment(self, candidate, evidence_tokens, lowered_evidence=""):
        if not evidence_tokens:
            return {
                "raw_score": 0.0,
                "bonus": 0.0,
                "anchor_hit": False,
                "name_hits": [],
                "code_hits": [],
                "matched_terms": [],
            }

        clean_evidence_tokens = {
            t for t in evidence_tokens if not _TTP_PATTERN.fullmatch(t)
        }
        name_hits = sorted(
            (t for t in (candidate["name_tokens"] & clean_evidence_tokens) if self.token_idf.get(t, 0.0) >= 1.25),
            key=lambda t: (-self.token_idf.get(t, 0.0), t),
        )
        code_hits = sorted(
            (t for t in (candidate["code_tokens"] & clean_evidence_tokens) if self.token_idf.get(t, 0.0) >= 1.45),
            key=lambda t: (-self.token_idf.get(t, 0.0), t),
        )
        desc_pool = candidate["tokens"] - candidate["name_tokens"] - candidate["code_tokens"]
        desc_hits = sorted(
            (t for t in (desc_pool & clean_evidence_tokens) if self.token_idf.get(t, 0.0) >= 2.05),
            key=lambda t: (-self.token_idf.get(t, 0.0), t),
        )

        name_phrase = candidate.get("name", "").strip().lower()
        phrase_bonus = (
            2.8
            if len(name_phrase) >= 5 and lowered_evidence and name_phrase in lowered_evidence
            else 0.0
        )

        # Peak-IDF Concept Anchor: check whether the most discriminative concept token in the technique's
        # title (or a high-IDF MITRE code token) is present, preventing false unseeded matches on generic nouns.
        peak_name_tokens = set()
        if candidate["name_tokens"]:
            max_name_idf = max(self.token_idf.get(t, 0.0) for t in candidate["name_tokens"])
            peak_name_tokens = {
                t for t in candidate["name_tokens"]
                if self.token_idf.get(t, 0.0) >= (max_name_idf - 0.35)
            }
        anchor_hit = bool(
            (peak_name_tokens & clean_evidence_tokens)
            or any(self.token_idf.get(t, 0.0) >= 2.8 for t in code_hits)
            or phrase_bonus > 0
        )

        name_score = sum(self.token_idf.get(t, 1.5) for t in name_hits[:4]) * 1.55 + phrase_bonus
        code_score = sum(self.token_idf.get(t, 1.8) for t in code_hits[:4]) * 1.35
        desc_score = sum(self.token_idf.get(t, 2.1) for t in desc_hits[:5]) * 0.55
        raw_score = name_score + code_score + desc_score
        bonus = min(0.35, raw_score / 18.0)

        matched_terms = list(dict.fromkeys(name_hits + code_hits + desc_hits[:5]))
        return {
            "raw_score": round(raw_score, 4),
            "bonus": round(bonus, 4),
            "anchor_hit": anchor_hit,
            "name_hits": name_hits,
            "code_hits": code_hits,
            "matched_terms": matched_terms,
        }

    def _relation(self, source, candidate, evidence_tokens=None, lowered_evidence=""):
        alignment = (
            self._score_evidence_alignment(candidate, evidence_tokens, lowered_evidence)
            if evidence_tokens
            else {"bonus": 0.0, "matched_terms": []}
        )
        matched_terms = alignment.get("matched_terms", [])
        evidence_note = (
            f"; matched evidence terms: {', '.join(matched_terms[:5])}"
            if matched_terms
            else ""
        )

        if candidate["parent_id"] and candidate["parent_id"] == source["id"]:
            base_weight = float(self.weights.get("parent_to_subtechnique", 1.0))
            return {
                "relation_type": "parent_to_subtechnique",
                "weight": base_weight + alignment["bonus"],
                "reason": (
                    "candidate is a sub-technique of the seed technique "
                    "(decompose parent seed to exact sub-technique)"
                    f"{evidence_note}"
                ),
            }
        if source["parent_id"] and source["parent_id"] == candidate["parent_id"]:
            configured_sibling = float(self.weights.get("sibling_subtechnique", 0.75))
            # Ensure sibling sub-techniques are not buried beneath generic semantic tactic neighbors
            base_sibling = max(configured_sibling, 0.86)
            token_sim = self._jaccard(source["tokens"], candidate["tokens"])
            return {
                "relation_type": "sibling_subtechnique",
                "weight": base_sibling + min(0.06, token_sim * 0.2) + alignment["bonus"],
                "reason": (
                    "candidate shares the same parent technique (sibling sub-technique; "
                    "promote alongside confirmed sibling if corroborated by evidence)"
                    f"{evidence_note}"
                ),
            }
        if source["parent_id"] and source["parent_id"] == candidate["id"]:
            return {
                "relation_type": "subtechnique_to_parent",
                "weight": min(float(self.weights.get("subtechnique_to_parent", 0.95)), 0.84),
                "reason": (
                    "candidate is the parent technique of the seed sub-technique "
                    "(use for family context; prefer exact sub-technique IDs in final table)"
                ),
            }

        shared_tactics = sorted(set(source["tactics"]) & set(candidate["tactics"]))
        shared_platforms = sorted(set(source["platforms"]) & set(candidate["platforms"]))
        token_similarity = self._jaccard(source["tokens"], candidate["tokens"])

        tactic_base = float(self.weights.get("shared_tactic_base", 0.24))
        tactic_step = float(self.weights.get("shared_tactic_per_item", 0.04))
        tactic_max = float(self.weights.get("shared_tactic_max_bonus", 0.16))
        platform_weight = float(self.weights.get("shared_platform", 0.08))
        min_token_sim = float(self.thresholds.get("min_token_similarity", 0.08))
        token_mult = float(self.weights.get("token_similarity_multiplier", 0.55))
        token_max = float(self.weights.get("token_similarity_max_bonus", 0.35))
        min_rel_weight = float(self.thresholds.get("min_relation_weight", 0.35))
        max_sem_weight = min(float(self.weights.get("max_semantic_neighbor", 0.9)), 0.85)

        weight = 0.0
        relation_bits = []
        if shared_tactics:
            weight += tactic_base + min(tactic_max, tactic_step * len(shared_tactics))
            relation_bits.append(f"shared tactic(s): {', '.join(shared_tactics[:3])}")
        if shared_platforms:
            weight += platform_weight
            relation_bits.append("shared platform scope")
        if token_similarity >= min_token_sim:
            weight += min(token_max, math.sqrt(token_similarity) * token_mult)
            relation_bits.append(f"procedure/description token overlap {token_similarity:.2f}")
        if alignment["bonus"] > 0:
            weight += min(0.12, alignment["bonus"] * 0.45)
            relation_bits.append(f"evidence overlap ({', '.join(matched_terms[:4])})")

        if weight < min_rel_weight:
            return {"relation_type": "weak_or_unrelated", "weight": 0.0, "reason": ""}

        return {
            "relation_type": "semantic_tactic_neighbor",
            "weight": min(weight, max_sem_weight),
            "reason": "; ".join(relation_bits),
        }

    def _tokens(self, value):
        return {
            token.lower()
            for token in _TOKEN_PATTERN.findall(str(value or ""))
            if token.lower() not in self.stopwords
        }

    def _jaccard(self, left, right):
        if not left or not right:
            return 0.0
        return len(left & right) / len(left | right)

    def _public_technique(self, technique):
        return {
            "id": technique.get("id", ""),
            "name": technique.get("name", ""),
            "tactics": technique.get("tactics", []),
            "is_subtechnique": technique.get("is_subtechnique", False),
        }
