from agents.llm_config import create_agent_llm
from prompts import build_analyst_prompt, build_analyst_revision_messages


class AnalystAgent:
    def __init__(self):
        self.llm, self.llm_settings = create_agent_llm(
            "analyst",
            temperature=0,
        )
        self.model = self.llm_settings.model

    def analyze_incident(self, hunt_results, raw_log, entity_context=None, ttp_relations_context=None):
        prompt = build_analyst_prompt()
        chain = prompt | self.llm
        analyst_log = str(raw_log or "")
        if ttp_relations_context:
            claims_marker = "\n\nEvidence claims (required)."
            trailing_contract = ""
            if claims_marker in analyst_log:
                base_log, tail = analyst_log.split(claims_marker, 1)
                analyst_log = base_log
                trailing_contract = claims_marker + tail
            analyst_log = (
                f"{analyst_log}\n\n"
                "Controlled MITRE ATT&CK relations graph context for horizontal TTP reasoning:\n"
                f"{ttp_relations_context}\n\n"
                "Use the graph context to consider related techniques, but include a Technique ID "
                "in the main MITRE ATT&CK Mapping table only when observed evidence or verified hunter "
                "findings support it. Account for every candidate Technique ID from verified hunter "
                "findings and the evidence-gated graph checklist inside the TTP Hypothesis Promotion "
                "Table with an explicit Promote, Reject, or Weak decision; promoted items must also "
                "appear in the main MITRE ATT&CK Mapping table with evidence, while Reject/Weak IDs "
                "must NOT appear in the main table or narrative Evidence Gaps (describe telemetry "
                "gaps in plain prose without quoting rejected Txxxx IDs). Prefer exact sub-techniques "
                f"over generic parents.{trailing_contract}"
            )
        content = chain.invoke({
            "results": hunt_results,
            "entities": entity_context or "{}",
            "log": analyst_log,
        }).content
        return self._content_to_text(content)

    def revise_claims(self, request, claims_json):
        """Targeted retry: one LLM call that rewrites only the analysis claims the gate flagged."""
        return self._content_to_text(self.llm.invoke(build_analyst_revision_messages(request, claims_json)).content)

    def _content_to_text(self, content):
        if isinstance(content, list):
            parts = []
            for part in content:
                if isinstance(part, dict):
                    if part.get("type") in {"thinking", "reasoning"}:
                        continue
                    if "text" in part:
                        parts.append(str(part["text"]))
                    elif "content" in part:
                        parts.append(str(part["content"]))
                else:
                    parts.append(str(part))
            return "\n".join(parts).strip()
        return str(content).strip()
