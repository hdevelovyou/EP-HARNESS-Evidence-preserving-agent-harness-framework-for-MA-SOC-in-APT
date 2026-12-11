"""Uniform post-run measurement: the same instrument for every configuration.

Configurations differ in what they enforce (nothing in MA-SOC and in the
Structured Capsule baseline; gate, semantic review and policy in EP-HARNESS),
but they must be measured the same way, or their numbers cannot be compared.
After a run, this module rebuilds a fresh ledger from the (masked) evidence
store and re-reads what the agents produced:

  findings   the last Hunter output of every task (all tasks, and the ones
             forwarded as Verified)
  analysis   the Analyst's text as written
  report     the sealed final report

Claims are read from an evidence_claims block when the output has one, and
otherwise derived line by line (as for MA-SOC's free text). Each claim is then
checked with the deterministic instruments only, never with a model:

  reference validity       cited events/artifacts that exist / all cited
  provenance completeness  OBSERVED/INFERRED claims citing an event, artifact or parent claim
  semantic verdicts        rule layer of ep_harness.semantic (no judge)
  unsupported claim rate   (UNRELATED + INSUFFICIENT + CONTRADICTED) / claims checked
  irrelevant citation rate cited events unrelated to their claim / cited events checked

Parent-claim references point at capsules of the run, not of this fresh
ledger, so they count toward provenance but not toward reference validity.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import replace
import re

from .adapters.masoc import (
    claims_from_text,
    finding_claims,
    ledger_from_evidence_store,
    observable_index,
    register_tool_artifacts,
    split_tool_audit,
)
from .capsule import Capsule
from .claim_parser import claims_from_records, extract_claims_block
from .semantic import SemanticVerifier

MEASUREMENT_VERSION = "measure-1"
_UNSUPPORTED = ("UNRELATED", "INSUFFICIENT", "CONTRADICTED")
_PARENT_REF_RE = re.compile(r"^CAP-([A-Za-z0-9_]+)-(?:VERIFIED|FINDING)(?:-a\d+)?#(c\d+)$", re.IGNORECASE)


def _metrics(claims_with_verdicts) -> dict:
    """claims_with_verdicts: list of (Claim, ClaimVerdict, valid_refs, total_refs)."""
    verdicts = Counter(v.verdict for _, v, _, _ in claims_with_verdicts)
    total_refs = sum(t for _, _, _, t in claims_with_verdicts)
    valid_refs = sum(ok for _, _, ok, _ in claims_with_verdicts)
    scoped = [c for c, _, _, _ in claims_with_verdicts if c.level in ("OBSERVED", "INFERRED")]
    anchored = sum(1 for c in scoped if c.event_ids or c.artifact_ids or c.parent_claims)
    checked = sum(n for verdict, n in verdicts.items() if verdict != "NOT_APPLICABLE")
    relevant = sum(len(v.relevant_events) for _, v, _, _ in claims_with_verdicts)
    irrelevant = sum(len(v.irrelevant_events) for _, v, _, _ in claims_with_verdicts)
    return {
        "claims": len(claims_with_verdicts),
        "levels": dict(Counter(c.level for c, _, _, _ in claims_with_verdicts)),
        "cited_references": total_refs,
        "reference_validity": round(valid_refs / total_refs, 4) if total_refs else None,
        "provenance_completeness": round(anchored / len(scoped), 4) if scoped else None,
        "verdicts": dict(verdicts),
        "unsupported_claim_rate": round(sum(verdicts[v] for v in _UNSUPPORTED) / checked, 4) if checked else None,
        "irrelevant_citation_rate": round(irrelevant / (relevant + irrelevant), 4) if relevant + irrelevant else None,
    }


class _Instrument:
    def __init__(self, evidence_store: dict, verified_claims: dict[str, list[dict]] | None = None):
        self.ledger = ledger_from_evidence_store(evidence_store)
        self.obs_index = observable_index(evidence_store)
        self.verifier = SemanticVerifier(self.ledger)
        self.sources: Counter = Counter()
        self._parent_events_by_ref: dict[str, tuple[str, ...]] = {}
        self._parent_events_by_task_claim: dict[tuple[str, str], tuple[str, ...]] = {}
        for task_id, items in (verified_claims or {}).items():
            for item in items or ():
                ref = str(item.get("ref", "")).strip()
                eids = tuple(str(e) for e in (item.get("event_ids") or ()) if e)
                if ref and eids:
                    self._parent_events_by_ref[ref] = eids
                    match = _PARENT_REF_RE.match(ref)
                    if match:
                        self._parent_events_by_task_claim[(match.group(1).upper(), match.group(2).lower())] = eids

    def _refs(self, claim) -> tuple[int, int]:
        refs = list(claim.event_ids) + list(claim.artifact_ids)
        valid = sum(1 for e in claim.event_ids if self.ledger.has_event(e))
        valid += sum(1 for a in claim.artifact_ids if self.ledger.has_artifact(a))
        return valid, len(refs)

    def _resolve_parent_events(self, parent_refs) -> tuple[str, ...]:
        events: list[str] = []
        seen: set[str] = set()
        for raw_ref in parent_refs or ():
            ref = str(raw_ref).strip()
            eids = self._parent_events_by_ref.get(ref)
            if not eids:
                match = _PARENT_REF_RE.match(ref)
                if match:
                    eids = self._parent_events_by_task_claim.get((match.group(1).upper(), match.group(2).lower()))
            for eid in eids or ():
                if eid not in seen and self.ledger.has_event(eid):
                    seen.add(eid)
                    events.append(eid)
        return tuple(events)

    def _check(self, capsule_id: str, kind: str, claims, *, resolve_parents: bool = False) -> list:
        capsule = Capsule(capsule_id, kind, "MEASURE", "hunter", "verifier", tuple(claims))
        out = []
        for c in capsule.claims:
            eval_claim = c
            if resolve_parents and not c.event_ids and c.parent_claims and c.level in ("OBSERVED", "INFERRED"):
                inherited = self._resolve_parent_events(c.parent_claims)
                if inherited:
                    eval_claim = replace(c, event_ids=inherited)
            out.append((c, self.verifier.check_claim(capsule, eval_claim), *self._refs(c)))
        return out

    def finding(self, task_id: str, output: str, *, is_verified: bool = False) -> list:
        body, audit = split_tool_audit(output)
        artifact_ids = register_tool_artifacts(self.ledger, task_id, audit)
        claims, source = finding_claims(body, self.obs_index, audit, artifact_ids)
        self.sources[f"findings:{source}"] += 1
        if is_verified:
            t_key = str(task_id).strip().upper()
            for c in claims:
                if c.claim_id and c.event_ids:
                    self._parent_events_by_task_claim.setdefault((t_key, c.claim_id.lower()), tuple(c.event_ids))
        return self._check(f"CAP-M-{task_id}-FINDING", "FINDING", claims)

    def text(self, name: str, text: str) -> list:
        parsed = extract_claims_block(text)
        if parsed.found:
            claims, source = claims_from_records(parsed.records), "agent"
        else:
            claims, source = claims_from_text(text, self.obs_index, []), "heuristic"
        self.sources[f"{name}:{source}"] += 1
        return self._check(f"CAP-M-{name.upper()}", "ANALYSIS", claims, resolve_parents=(name == "analysis"))


def measure_run(evidence_store: dict, final_results: list[dict], analysis_text: str = "",
                report_text: str = "", verified_claims: dict[str, list[dict]] | None = None) -> dict:
    instrument = _Instrument(evidence_store, verified_claims=verified_claims)
    all_findings, forwarded = [], []
    for item in final_results:
        is_ver = item.get("status") == "Verified"
        checked = instrument.finding(
            str(item.get("task_id", "")),
            str(item.get("result", "") or ""),
            is_verified=is_ver,
        )
        all_findings += checked
        if is_ver:
            forwarded += checked
    return {
        "version": MEASUREMENT_VERSION,
        "tasks": len(final_results),
        "task_status": dict(Counter(str(i.get("status")) for i in final_results)),
        "findings": _metrics(all_findings),
        "forwarded_findings": _metrics(forwarded),
        "analysis": _metrics(instrument.text("analysis", analysis_text)),
        "report": _metrics(instrument.text("report", report_text)),
        "claim_sources": dict(instrument.sources),
    }
