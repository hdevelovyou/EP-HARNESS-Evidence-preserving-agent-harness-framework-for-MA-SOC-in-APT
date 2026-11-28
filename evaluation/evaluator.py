import ipaddress
import json
import os
import re

from dotenv import load_dotenv
from langchain_core.output_parsers import JsonOutputParser
from langchain_openai import ChatOpenAI

from src.domain_pack import load_domain_pack

load_dotenv()

_DEFAULT_FILE_EXTENSIONS = (
    "7z", "aspx", "bat", "bin", "cab", "cmd", "db", "dit", "dll", "dmp",
    "doc", "docm", "docx", "exe", "hta", "js", "jse", "lnk", "log", "msi",
    "pdf", "ps1", "py", "rar", "sh", "sys", "tmp", "txt", "url", "vbs",
    "xls", "xlsx", "xml", "zip",
)
_DEFAULT_DOMAIN_TLDS = (
    "com", "net", "org", "info", "biz", "vn", "io", "ru", "xyz",
    "top", "cc", "cn", "gov", "edu", "mil", "uk", "de", "fr", "jp",
    "kr", "cloud", "online", "site", "tech", "dev", "app", "me", "co",
    "us", "in", "br", "au", "ca",
)
_TECHNIQUE_ID_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b", re.IGNORECASE)
_TABLE_SEPARATOR_RE = re.compile(r"^\s*\|?(?:\s*:?-{2,}:?\s*\|)+\s*:?-{2,}:?\s*\|?\s*$")

_MITRE_SECTION_HEADING_PATTERNS = (
    re.compile(r"(?im)^(?:#{1,6}\s*|\*\*\s*)4\.?\s*[^\n]*\bMITRE\b[^\n]*$"),
    re.compile(r"(?im)^#{1,6}\s*(?:Tóm\s*tắt\s*)?MITRE\s+ATT&CK\b[^\n]*$"),
)
_MITRE_SECTION_END_PATTERN = re.compile(
    r"(?im)^(?:"
    r"#{1,6}\s*(?:[5-9]\b|Impact\b|Tác\s*động\b|Remediation\b|Khuyến\s*nghị\b|"
    r"Indicators\b|Bảng\s*chỉ\s*số\b|Appendix\b|Phụ\s*lục\b)"
    r"|\*\*\s*[5-9]\.\s+\S"
    r")"
)

_IOC_SECTION_HEADING_PATTERNS = (
    re.compile(
        r"(?im)^(?:#{1,6}\s*|\*\*\s*)7\.?\s*[^\n]*"
        r"(?:Indicators\s+of\s+Compromise|\bIOCs?\b|Bảng\s*chỉ\s*số)[^\n]*$"
    ),
    re.compile(
        r"(?im)^#{1,6}\s*(?:Indicators\s+of\s+Compromise|"
        r"Bảng\s*chỉ\s*số[^\n]*(?:IOC|tổn\s*hại|xâm\s*nhập|tổng\s*hợp))\b[^\n]*$"
    ),
)

_APPENDIX_HEADING_PATTERNS = (
    re.compile(
        r"(?im)^(?:#{1,6}\s*|\*\*\s*)?(?:8\.?\s*)?(?:Appendix|Phụ\s*lục)\b[^\n]*"
        r"(?:Benchmark\s+Expected\s+Artifacts|Expected\s+Artifacts|Core\s+Artifacts|Tổng\s*hợp\s*IOC)[^\n]*$"
    ),
    re.compile(
        r"(?im)^(?:#{1,6}\s*|\*\*\s*)8\.?\s*(?:Appendix|Phụ\s*lục|Benchmark\s+Expected\s+Artifacts)\b[^\n]*$"
    ),
    re.compile(
        r"(?im)^#{1,6}\s*(?:Appendix|Phụ\s*lục)\b[^\n]*$"
    ),
)
_APPENDIX_END_PATTERN = re.compile(
    r"(?im)^(?:\s*```|#{1,6}\s*(?:9\b|References\b|Tài\s*liệu\b))"
)
_APPENDIX_SLOT_LINE_RE = re.compile(
    r"(?im)^\s*(?:[-*+•]\s*|\d+[.)]\s*)?\*{0,2}`?"
    r"(proc|processes|file|files|net|network|host|hosts)"
    r"(?:`?\*{0,2}\s*:|\s*:\s*`?\*{0,2})\s*(.+)$"
)
_APPENDIX_SLOT_TABLE_RE = re.compile(
    r"(?im)^\s*\|\s*\*{0,2}`?"
    r"(proc|processes|file|files|net|network|host|hosts)"
    r"`?\*{0,2}\s*\|\s*([^|\n]+)\|"
)
_APPENDIX_EXCLUSION_PAREN_RE = re.compile(
    r"(?i)(?:\([^)\n]*(?:exclud|omit|not\s+includ|filtered|benign|"
    r"loại\s*trừ|loại\s*bỏ|không\s*tính|không\s*đưa|ngoại\s*trừ)[^)\n]*\)"
    r"|\[[^\]\n]*(?:exclud|omit|not\s+includ|filtered|benign|"
    r"loại\s*trừ|loại\s*bỏ|không\s*tính|không\s*đưa|ngoại\s*trừ)[^\]\n]*\])"
)
_APPENDIX_EXCLUSION_TAIL_RE = re.compile(
    r"(?i)(?:—|--|;)\s*(?:exclud|omit|not\s+includ|filtered|"
    r"loại\s*trừ|loại\s*bỏ|không\s*tính|không\s*đưa|ngoại\s*trừ).*$"
)
_EMPTY_SLOT_RE = re.compile(
    r"(?i)^\s*`?\*{0,2}\s*(?:none|none\s+observed|n/?a|nil|empty|"
    r"không\s*có|không\s*ghi\s*nhận|trống|-|—)\s*\*{0,2}`?\s*\.?\s*$"
)

_TTP_HEADER_ID_RE = re.compile(
    r"(?i)\b(?:technique\s*id|candidate\s*id|ttp\s*id|mitre\s*id|"
    r"mã\s*kỹ\s*thuật|mã\s*ttp|technique|candidate)\b|^`?\*{0,2}id\*{0,2}`?$"
)
_TTP_HEADER_DECISION_RE = re.compile(
    r"(?i)\b(?:decision|verdict|disposition|quyết\s*định|kết\s*luận\s*duyệt)\b"
)
_CELL_REJECT_RE = re.compile(
    r"(?i)^\s*\*{0,2}`?\s*(?:reject|rejected|weak|exclude|excluded|drop|dropped|"
    r"unsupported|bác\s*bỏ|loại\s*bỏ|bị\s*loại|yếu|không\s*đưa\s*vào)\b"
)
_CELL_PROMOTE_RE = re.compile(
    r"(?i)^\s*\*{0,2}`?\s*(?:promote|promoted|accept|accepted|keep|kept|"
    r"supported|confirm|confirmed|chấp\s*nhận|đưa\s*vào|giữ)\b"
)
_IOC_BENIGN_CLASS_RE = re.compile(
    r"(?i)^\s*\*{0,2}`?\s*(?:benign|excluded|exclude|not\s+an?\s+ioc|"
    r"false\s+positive|lành\s*tính|loại\s*bỏ|loại\s*trừ)\b"
)
_PROSE_NEGATION_LINE_RE = re.compile(
    r"(?i)(?:\b(?:reject|rejected|weak|excluded|exclude|not\s+included|"
    r"not\s+supported|ruled\s+out|unsupported|evidence\s+gaps?)\b|"
    r"bác\s*bỏ|bị\s*loại|loại\s*bỏ|loại\s*trừ|không\s*đưa\s*vào|"
    r"khoảng\s*trống\s*bằng\s*chứng|đánh\s*giá\s*\*{0,2}(?:reject|weak)|"
    r"bị\s*đánh\s*giá\s*\*{0,2}(?:reject|weak))"
)


def _split_pipe_cells(line):
    return [cell.strip() for cell in line.strip().strip("|").split("|")]


def _parse_markdown_tables(text):
    """Parse contiguous Markdown pipe tables into [{'headers': [...], 'rows': [[...], ...]}]."""
    tables = []
    current_lines = []
    for raw_line in str(text or "").splitlines():
        stripped = raw_line.strip()
        if stripped.startswith("|") and stripped.count("|") >= 2:
            current_lines.append(stripped)
        else:
            if current_lines:
                tables.append(current_lines)
                current_lines = []
    if current_lines:
        tables.append(current_lines)

    parsed_tables = []
    for block in tables:
        if len(block) >= 2 and _TABLE_SEPARATOR_RE.match(block[1]):
            headers = _split_pipe_cells(block[0])
            data_lines = [line for line in block[2:] if not _TABLE_SEPARATOR_RE.match(line)]
        else:
            first_cells = _split_pipe_cells(block[0])
            if not _TECHNIQUE_ID_RE.search(block[0]) and any(
                re.search(r"(?i)\b(?:type|value|technique|candidate|claim|tactic|decision)\b", c)
                for c in first_cells
            ):
                headers = first_cells
                data_lines = [line for line in block[1:] if not _TABLE_SEPARATOR_RE.match(line)]
            else:
                headers = []
                data_lines = [line for line in block if not _TABLE_SEPARATOR_RE.match(line)]
        rows = [_split_pipe_cells(line) for line in data_lines]
        parsed_tables.append({"headers": headers, "rows": rows})
    return parsed_tables


def _resolve_id_col_index(headers):
    for idx, header in enumerate(headers):
        cleaned = header.strip().strip("*` ")
        if _TTP_HEADER_ID_RE.search(cleaned):
            return idx
    if headers and re.match(r"(?i)^(?:#|no\.?|stt|index)$", headers[0].strip().strip("*` ")):
        return 1 if len(headers) > 1 else 0
    return 0


def extract_report_mitre_ttps(report_text):
    """Extract promoted MITRE Technique IDs strictly from Section 4 (MITRE ATT&CK Summary) of FINAL_REPORT_SOC.md.

    Isolates the benchmark TTP metric set from narrative prose, Evidence Gaps notes,
    and explicitly rejected/weak TTP mentions elsewhere in the report.
    """
    text = str(report_text or "")
    if not text.strip():
        return [], "empty_report"

    section_body = ""
    for pattern in _MITRE_SECTION_HEADING_PATTERNS:
        match = pattern.search(text)
        if match:
            remainder = text[match.end():]
            end_match = _MITRE_SECTION_END_PATTERN.search(remainder)
            section_body = remainder[:end_match.start()] if end_match else remainder
            break

    if section_body:
        table_ttps = set()
        saw_mitre_table = False
        for table in _parse_markdown_tables(section_body):
            headers = table["headers"]
            id_col = _resolve_id_col_index(headers)
            decision_cols = [
                idx for idx, h in enumerate(headers) if _TTP_HEADER_DECISION_RE.search(h)
            ]
            for cells in table["rows"]:
                if not cells:
                    continue
                if decision_cols:
                    if any(idx < len(cells) and _CELL_REJECT_RE.search(cells[idx]) for idx in decision_cols):
                        continue
                elif any(_CELL_REJECT_RE.search(cell) for cell in cells):
                    continue

                target_cell = cells[id_col] if id_col < len(cells) else cells[0]
                row_matches = _TECHNIQUE_ID_RE.findall(target_cell)
                if not row_matches and id_col == 0 and len(cells) > 1 and cells[0].isdigit():
                    row_matches = _TECHNIQUE_ID_RE.findall(cells[1])
                if row_matches:
                    saw_mitre_table = True
                    table_ttps.update(m.upper() for m in row_matches)

        if saw_mitre_table:
            return sorted(table_ttps), "section_4_mitre_table"

        kept_lines = [
            line for line in section_body.splitlines()
            if not _PROSE_NEGATION_LINE_RE.search(line)
        ]
        prose_ttps = sorted({m.upper() for m in _TECHNIQUE_ID_RE.findall("\n".join(kept_lines))})
        if prose_ttps:
            return prose_ttps, "section_4_filtered_prose"

    kept_lines = [
        line for line in text.splitlines()
        if not _PROSE_NEGATION_LINE_RE.search(line)
    ]
    return sorted({m.upper() for m in _TECHNIQUE_ID_RE.findall("\n".join(kept_lines))}), "report_filtered_fallback"


def extract_analyst_ttp_decisions(analyst_text):
    """Parse Analyst output into disjoint 'promoted', 'rejected_or_weak', and 'accounted' TTP sets.

    Reads the main MITRE ATT&CK Mapping table and the TTP Hypothesis Promotion Table
    strictly from their Technique/Candidate ID columns so Rationale/Evidence prose
    and Section 8 Evidence Gaps never pollute promoted TTP counts.
    """
    text = str(analyst_text or "")
    if not text.strip():
        return {"promoted": [], "rejected_or_weak": [], "accounted": []}

    main_mapping = set()
    promoted_checklist = set()
    rejected_or_weak = set()
    saw_ttp_table = False

    for table in _parse_markdown_tables(text):
        headers = table["headers"]
        if headers and not any(_TTP_HEADER_ID_RE.search(h.strip().strip("*` ")) for h in headers):
            continue
        id_col = _resolve_id_col_index(headers)
        decision_cols = [
            idx for idx, h in enumerate(headers) if _TTP_HEADER_DECISION_RE.search(h)
        ]
        for cells in table["rows"]:
            if not cells:
                continue
            target_cell = cells[id_col] if id_col < len(cells) else cells[0]
            row_ids = {m.upper() for m in _TECHNIQUE_ID_RE.findall(target_cell)}
            if not row_ids and id_col == 0 and len(cells) > 1 and cells[0].isdigit():
                row_ids = {m.upper() for m in _TECHNIQUE_ID_RE.findall(cells[1])}
            if not row_ids:
                continue

            saw_ttp_table = True
            if decision_cols:
                dec_text = " ".join(cells[idx] for idx in decision_cols if idx < len(cells))
                if _CELL_REJECT_RE.search(dec_text):
                    rejected_or_weak.update(row_ids)
                elif _CELL_PROMOTE_RE.search(dec_text):
                    promoted_checklist.update(row_ids)
                elif any(_CELL_REJECT_RE.search(c) for c in cells):
                    rejected_or_weak.update(row_ids)
                else:
                    promoted_checklist.update(row_ids)
            else:
                if any(_CELL_REJECT_RE.search(c) for c in cells):
                    rejected_or_weak.update(row_ids)
                else:
                    main_mapping.update(row_ids)

    for line in text.splitlines():
        if line.strip().startswith("|"):
            continue
        if _PROSE_NEGATION_LINE_RE.search(line):
            rejected_or_weak.update(m.upper() for m in _TECHNIQUE_ID_RE.findall(line))

    if saw_ttp_table and (main_mapping or promoted_checklist):
        promoted = (main_mapping | promoted_checklist) - (rejected_or_weak - main_mapping)
    else:
        kept_lines = [
            line for line in text.splitlines()
            if not _PROSE_NEGATION_LINE_RE.search(line)
        ]
        promoted = {m.upper() for m in _TECHNIQUE_ID_RE.findall("\n".join(kept_lines))}

    pure_rejected = rejected_or_weak - promoted
    accounted = promoted | pure_rejected
    return {
        "promoted": sorted(promoted),
        "rejected_or_weak": sorted(pure_rejected),
        "accounted": sorted(accounted),
    }


def extract_report_ioc_section(report_text):
    """Extract operational IOC values strictly from Section 7 (Indicators of Compromise table) of FINAL_REPORT_SOC.md.

    Isolates operational IOC extraction from Sections 1-6 narrative/remediation examples and Section 8 Appendix.
    """
    text = str(report_text or "")
    if not text.strip():
        return ""

    section_body = ""
    for pattern in _IOC_SECTION_HEADING_PATTERNS:
        match = pattern.search(text)
        if match:
            remainder = text[match.end():]
            end_pos = len(remainder)
            for app_pat in _APPENDIX_HEADING_PATTERNS:
                app_match = app_pat.search(remainder)
                if app_match and app_match.start() < end_pos:
                    end_pos = app_match.start()
            fence_match = _APPENDIX_END_PATTERN.search(remainder)
            if fence_match and fence_match.start() < end_pos:
                end_pos = fence_match.start()
            section_body = remainder[:end_pos].strip()
            break

    if not section_body:
        return ""

    extracted_values = []
    for table in _parse_markdown_tables(section_body):
        headers = table["headers"]
        val_col = None
        class_cols = []
        for idx, h in enumerate(headers):
            cleaned = h.strip().strip("*` ")
            if val_col is None and re.search(
                r"(?i)\b(?:value|indicator|observable|artifact|giá\s*trị|chỉ\s*số)\b",
                cleaned,
            ):
                val_col = idx
            if re.search(r"(?i)\b(?:classification|status|verdict|phân\s*loại|trạng\s*thái)\b", cleaned):
                class_cols.append(idx)
        if val_col is None and len(headers) >= 2:
            val_col = 1

        if val_col is not None:
            for cells in table["rows"]:
                if val_col >= len(cells):
                    continue
                if any(idx < len(cells) and _IOC_BENIGN_CLASS_RE.search(cells[idx]) for idx in class_cols):
                    continue
                val_text = cells[val_col].strip()
                if val_text and not _EMPTY_SLOT_RE.match(val_text):
                    extracted_values.append(val_text)

    if extracted_values:
        return "\n".join(extracted_values)

    kept_lines = [
        line for line in section_body.splitlines()
        if not _PROSE_NEGATION_LINE_RE.search(line)
    ]
    return "\n".join(kept_lines).strip()


class SOCEvaluator:
    """Post-seal evaluation engine. Must ONLY be invoked after FINAL_REPORT_SOC.md is sealed."""

    def __init__(self, domain_pack=None):
        self._llm = None
        self.parser = JsonOutputParser()
        self.openai_input_tokens = 0
        self.openai_output_tokens = 0

        pack = domain_pack if isinstance(domain_pack, dict) else load_domain_pack()
        curator_cfg = pack.get("ioc_curator", {})
        tools_cfg = pack.get("tools", {})

        raw_exts = (
            curator_cfg.get("file_pattern_extensions")
            or tools_cfg.get("pattern_file_suffixes")
            or list(_DEFAULT_FILE_EXTENSIONS)
        )
        exts = sorted({str(ext).lower().lstrip(".") for ext in raw_exts if ext} | set(_DEFAULT_FILE_EXTENSIONS))
        ext_union = "|".join(re.escape(ext) for ext in exts)
        self._entity_file_pattern = re.compile(
            rf"\b(?:[a-zA-Z]:\\[\\\w\.-]+)?\\?[\w\.-]+\.(?:{ext_union})\b",
            re.IGNORECASE,
        )
        self._ioc_file_pattern = re.compile(
            rf"\b[\w\.-]+\.(?:{ext_union})\b",
            re.IGNORECASE,
        )

        raw_tlds = curator_cfg.get("domain_tlds") or list(_DEFAULT_DOMAIN_TLDS)
        tlds = sorted({str(tld).lower().lstrip(".") for tld in raw_tlds if tld} | set(_DEFAULT_DOMAIN_TLDS))
        tld_union = "|".join(re.escape(tld) for tld in tlds)
        self._domain_pattern = re.compile(
            rf"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{{0,61}}[a-zA-Z0-9])?\.)+(?:{tld_union})\b",
            re.IGNORECASE,
        )
        self._file_suffix_set = set(exts)
        self._known_contextual_domains = {
            str(d).strip().lower() for d in curator_cfg.get("known_contextual_domains", []) if d
        }
        self._contextual_domain_suffixes = tuple(
            str(s).strip().lower() for s in curator_cfg.get("contextual_domain_suffixes", []) if s
        )
        self._contextual_ip_prefixes = tuple(
            str(rule.get("ip_prefix", "")).strip()
            for rule in curator_cfg.get("contextual_ip_rules", [])
            if isinstance(rule, dict) and str(rule.get("ip_prefix", "")).strip()
            and not str(rule.get("when_text_contains", "")).strip()
        )

    @property
    def llm(self):
        if self._llm is None:
            self._llm = ChatOpenAI(
                model="gpt-4o",
                api_key=os.getenv("OPENAI_API_KEY"),
                temperature=0,
            )
        return self._llm

    def extract_benchmark_appendix(self, report_text):
        """Extract strictly the structured proc/file/net slots from Section 8 Benchmark Appendix."""
        text = str(report_text or "")
        if not text.strip():
            return ""

        appendix_body = ""
        for pattern in _APPENDIX_HEADING_PATTERNS:
            matches = list(pattern.finditer(text))
            if matches:
                last_match = matches[-1]
                remainder = text[last_match.end():]
                end_match = _APPENDIX_END_PATTERN.search(remainder)
                appendix_body = (remainder[:end_match.start()] if end_match else remainder).strip()
                if appendix_body:
                    break

        if not appendix_body:
            return ""

        slot_lines = []
        for match in _APPENDIX_SLOT_LINE_RE.finditer(appendix_body):
            cat = match.group(1).lower()
            raw_val = match.group(2).strip()
            cleaned_val = _APPENDIX_EXCLUSION_PAREN_RE.sub("", raw_val)
            cleaned_val = _APPENDIX_EXCLUSION_TAIL_RE.sub("", cleaned_val).strip()
            if cleaned_val and not _EMPTY_SLOT_RE.match(cleaned_val):
                slot_lines.append(f"{cat}: {cleaned_val}")

        for match in _APPENDIX_SLOT_TABLE_RE.finditer(appendix_body):
            cat = match.group(1).lower()
            raw_val = match.group(2).strip()
            cleaned_val = _APPENDIX_EXCLUSION_PAREN_RE.sub("", raw_val)
            cleaned_val = _APPENDIX_EXCLUSION_TAIL_RE.sub("", cleaned_val).strip()
            if cleaned_val and not _EMPTY_SLOT_RE.match(cleaned_val):
                slot_lines.append(f"{cat}: {cleaned_val}")

        if slot_lines:
            return "\n".join(slot_lines)

        kept_lines = [
            line for line in appendix_body.splitlines()
            if line.strip() and not _PROSE_NEGATION_LINE_RE.search(line)
        ]
        return "\n".join(kept_lines).strip()

    def extract_promoted_report_ttps(self, report_text):
        """Return (promoted_ttps, source_tag) strictly from Section 4 MITRE ATT&CK Summary."""
        return extract_report_mitre_ttps(report_text)

    def _extract_entities(self, text, source_type="log"):
        """Rule-based entity extraction with strict isolation between scoring sections and report prose."""
        if isinstance(text, dict):
            text = json.dumps(text)
        elif isinstance(text, list):
            text = "\n".join(str(item) for item in text)
        else:
            text = str(text)

        normalized_text = self._defang_to_plain(text)
        entities = {
            "ips": [],
            "hosts": [],
            "users": [],
            "processes": [],
            "files": [],
            "techniques": [],
            "hashes": [],
        }

        is_agent_ioc_scope = source_type in {"report", "report_appendix", "curated_iocs"}
        if source_type == "report":
            entities["techniques"], _ = extract_report_mitre_ttps(normalized_text)
            ioc_section_text = extract_report_ioc_section(normalized_text)
            if ioc_section_text:
                ioc_scan_text = self._defang_to_plain(ioc_section_text)
            else:
                ioc_scan_text = "\n".join(
                    line for line in normalized_text.splitlines()
                    if not _PROSE_NEGATION_LINE_RE.search(line)
                )
        elif source_type in {"report_appendix", "curated_iocs"}:
            entities["techniques"] = []
            ioc_scan_text = normalized_text
        else:
            entities["techniques"] = sorted({
                m.upper() for m in _TECHNIQUE_ID_RE.findall(normalized_text)
            })
            ioc_scan_text = normalized_text

        ip_pattern = r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b"
        raw_ips = set(re.findall(ip_pattern, ioc_scan_text))
        if is_agent_ioc_scope and self._contextual_ip_prefixes:
            raw_ips = {
                ip for ip in raw_ips
                if not any(ip.startswith(prefix) for prefix in self._contextual_ip_prefixes)
            }
        entities["ips"] = sorted(raw_ips)

        found_files = sorted(set(self._entity_file_pattern.findall(ioc_scan_text)))
        for file_name in found_files:
            base_lower = os.path.basename(file_name).lower()
            if is_agent_ioc_scope and base_lower.startswith("__psscriptpolicytest_"):
                continue
            if file_name.lower().endswith(".exe"):
                entities["processes"].append(file_name)
            else:
                entities["files"].append(file_name)

        found_domains = set()
        for domain in self._domain_pattern.findall(ioc_scan_text):
            domain_lower = domain.lower()
            suffix = domain_lower.rsplit(".", 1)[-1] if "." in domain_lower else ""
            if suffix in self._file_suffix_set:
                continue
            if is_agent_ioc_scope:
                if domain_lower in self._known_contextual_domains:
                    continue
                if self._contextual_domain_suffixes and domain_lower.endswith(self._contextual_domain_suffixes):
                    continue
            found_domains.add(domain)
        entities["hosts"] = sorted(found_domains)

        user_pattern = r"\b[A-Za-z0-9_ -]+\\[A-Za-z0-9_-]+\b"
        found_users = re.findall(user_pattern, ioc_scan_text)
        entities["users"] = sorted(set(
            user for user in found_users
            if not user.lower().endswith((".exe", ".dll", ".sys"))
        ))

        if source_type != "report_appendix":
            hash_pattern = r"\b(?:[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64})\b"
            text_without_imphash = re.sub(r"\bIMPHASH=[0-9a-fA-F]{32}\b", "", ioc_scan_text, flags=re.IGNORECASE)
            entities["hashes"] = sorted(set(re.findall(hash_pattern, text_without_imphash)))

        return entities

    def compare_entities(self, pre_json, post_json):
        metrics = {}
        all_categories = [
            "ips",
            "hosts",
            "users",
            "processes",
            "files",
            "techniques",
            "hashes",
        ]

        total_g_log = 0
        total_p_agent = 0
        total_intersection = 0
        enrichment_entities = []

        for cat in all_categories:
            g_log_set = set(pre_json.get(cat, []))
            p_agent_set = set(post_json.get(cat, []))
            intersection = g_log_set.intersection(p_agent_set)
            extras = p_agent_set - g_log_set

            for entity in extras:
                enrichment_entities.append({"type": cat, "value": entity})

            total_g_log += len(g_log_set)
            total_p_agent += len(p_agent_set)
            total_intersection += len(intersection)

            metrics[cat] = {
                "needed": sorted(g_log_set),
                "found": sorted(intersection),
                "missing": sorted(g_log_set - p_agent_set),
                "extra_enrichment": sorted(extras),
            }

        precision = (total_intersection / total_p_agent) if total_p_agent > 0 else 0.0
        recall = (total_intersection / total_g_log) if total_g_log > 0 else 1.0
        f1_score = (
            2 * (precision * recall) / (precision + recall)
            if precision + recall > 0
            else 0.0
        )

        return {
            "layer_1_metrics": {
                "precision": round(precision, 4),
                "recall": round(recall, 4),
                "f1_score": round(f1_score, 4),
            },
            "enrichment_list": enrichment_entities,
            "details": metrics,
        }

    def _flatten_to_strings(self, data_list):
        result = []
        for item in data_list:
            if isinstance(item, dict):
                result.extend(self._flatten_to_strings(item.values()))
            elif isinstance(item, list) or isinstance(item, tuple):
                result.extend(self._flatten_to_strings(item))
            else:
                result.append(str(item).strip())
        return result

    def _defang_to_plain(self, value):
        return (
            str(value)
            .replace("[.]", ".")
            .replace("(.)", ".")
            .replace("hxxps://", "https://")
            .replace("hxxp://", "http://")
        )

    def _normalize_techniques(self, values):
        techniques = set()
        for value in self._flatten_to_strings(values):
            for match in re.findall(r"\bT\d{4}(?:\.\d{3})?\b", value, re.IGNORECASE):
                techniques.add(match.upper())
        return techniques

    def _normalize_iocs(self, values):
        normalized = set()
        ip_pattern = r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b"
        hash_pattern = r"\b(?:[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64})\b"

        for raw_value in self._flatten_to_strings(values):
            value = self._defang_to_plain(raw_value).strip().lower()
            if not value:
                continue

            extracted = set()
            for match in re.findall(ip_pattern, value):
                if self._is_public_ip(match):
                    extracted.add(match.lower())
            for domain in self._domain_pattern.findall(value):
                suffix = domain.rsplit(".", 1)[-1].lower() if "." in domain else ""
                if suffix not in self._file_suffix_set:
                    extracted.add(domain.lower())
            extracted.update(match.lower() for match in self._ioc_file_pattern.findall(value))
            text_without_imphash = re.sub(r"\bimphash=[0-9a-f]{32}\b", "", value, flags=re.IGNORECASE)
            extracted.update(match.lower() for match in re.findall(hash_pattern, text_without_imphash))

            normalized.update(extracted)

        return normalized

    def _is_public_ip(self, value):
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            return False
        return not (
            address.is_private
            or address.is_loopback
            or address.is_link_local
            or address.is_multicast
        )

    def _set_metrics(self, expected, found):
        intersection = expected.intersection(found)
        union = expected.union(found)
        precision = len(intersection) / len(found) if found else 0.0
        recall = len(intersection) / len(expected) if expected else 1.0
        f1 = (
            2 * precision * recall / (precision + recall)
            if precision + recall > 0
            else 0.0
        )
        jaccard = len(intersection) / len(union) if union else 0.0
        return {
            "precision": precision,
            "recall": recall,
            "f1": f1,
            "jaccard": jaccard,
            "matched": intersection,
        }

    def calculate_layer_2_jaccard(self, ground_truth, ma_entities, w_i=0.7, w_j=0.3):
        t_expert = self._normalize_techniques(ground_truth.get("T_expert", []))

        i_expert_dict = ground_truth.get("I_expert", {})
        i_expert_raw = (
            i_expert_dict.get("atomic", [])
            + i_expert_dict.get("computed", [])
        )
        i_expert = self._normalize_iocs(i_expert_raw)

        t_ma = self._normalize_techniques(ma_entities.get("techniques", []))

        ma_ioc_values = []
        for cat in ["ips", "hosts", "processes", "files", "hashes"]:
            ma_ioc_values.extend(ma_entities.get(cat, []))
        i_ma = self._normalize_iocs(ma_ioc_values)

        t_metrics = self._set_metrics(t_expert, t_ma)
        i_metrics = self._set_metrics(i_expert, i_ma)

        score_l2 = (w_i * t_metrics["f1"]) + (w_j * i_metrics["f1"])
        jaccard_l2 = (w_i * t_metrics["jaccard"]) + (w_j * i_metrics["jaccard"])
        score_10 = round(score_l2 * 10, 2)

        return {
            "enrichment_quality_score": score_10,
            "weighted_f1_score": round(score_l2, 4),
            "weighted_jaccard_score": round(jaccard_l2, 4),
            "jaccard_ttps": round(t_metrics["jaccard"], 4),
            "jaccard_iocs": round(i_metrics["jaccard"], 4),
            "f1_ttps": round(t_metrics["f1"], 4),
            "f1_iocs": round(i_metrics["f1"], 4),
            "precision_ttps": round(t_metrics["precision"], 4),
            "precision_iocs": round(i_metrics["precision"], 4),
            "recall_ttps": round(t_metrics["recall"], 4),
            "recall_iocs": round(i_metrics["recall"], 4),
            "weights_used": {"w_i (TTPs)": w_i, "w_j (IOCs)": w_j},
            "details": {
                "TTPs": {
                    "expert_expected": sorted(t_expert),
                    "agent_found": sorted(t_ma),
                    "matched": sorted(t_metrics["matched"]),
                },
                "IOCs": {
                    "expert_expected": sorted(i_expert),
                    "agent_found": sorted(i_ma),
                    "matched": sorted(i_metrics["matched"]),
                },
            },
        }
