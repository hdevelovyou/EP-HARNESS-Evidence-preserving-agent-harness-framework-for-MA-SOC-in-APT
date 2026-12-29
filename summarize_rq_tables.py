"""Generate RQ1, RQ2, and RQ3 Markdown summary tables from finished EP-HARNESS runs.

Usage examples:
    python summarize_rq_tables.py                        # defaults to --name pilot5_S23
    python summarize_rq_tables.py --name pilot5_S23
    python summarize_rq_tables.py --name main25_deepseek --out rq_25runs_summary.md
"""

from __future__ import annotations

import argparse
import json
import statistics
from pathlib import Path

CONFIG_ORDER = (
    "B0_masoc",
    "B1_structured_capsule",
    "B1c_structured_capsule_cards",
    "L1_gate",
    "L2_semantic",
    "Full_ep_harness",
)


def _fmt(value, digits: int = 4) -> str:
    if value is None:
        return "—"
    if isinstance(value, float):
        return f"{value:.{digits}f}"
    return str(value)


def _find_latest_run_dir(runs_root: Path, run_name: str) -> Path | None:
    candidates = sorted(
        folder
        for folder in runs_root.glob(f"{run_name}_*")
        if folder.is_dir() and (folder / "eval_report.json").exists()
    )
    return candidates[-1] if candidates else None


def _load_run_metrics(run_dir: Path, config: str, scenario: str, repeat: int = 1) -> dict:
    ev = json.loads((run_dir / "eval_report.json").read_text(encoding="utf-8"))
    ech_path = run_dir / "ech_measurement.json"
    rea_path = run_dir / "reasoning_eval_report.json"
    aud_path = run_dir / "ech_inline_audit.json"

    ech = json.loads(ech_path.read_text(encoding="utf-8")) if ech_path.exists() else {}
    rea = (
        json.loads(rea_path.read_text(encoding="utf-8"))
        if rea_path.exists()
        else (ev.get("reasoning_audit") or {})
    )
    aud = json.loads(aud_path.read_text(encoding="utf-8")) if aud_path.exists() else {}

    l2 = ev.get("layer_2_audit") or {}
    pol = ev.get("ioc_scoring_policy") or {}
    meta = ev.get("metadata") or {}
    om = meta.get("openai_metrics") or {}

    tok_in = om.get("input_tokens", 0) or 0
    tok_out = om.get("output_tokens", 0) or 0
    tok_m = (tok_in + tok_out) / 1e6
    sl2 = float(l2.get("enrichment_quality_score", 0.0) or 0.0)
    ors = rea.get("overall_reasoning_score")

    eta_l2 = (sl2 / tok_m) if tok_m > 0 else 0.0
    eta_ors = (float(ors) / tok_m) if (tok_m > 0 and isinstance(ors, (int, float))) else None

    stages = rea.get("stages") or {}
    hunt_rb = (stages.get("hunt_results") or {}).get("rule_based") or {}
    ana_rb = (stages.get("analyst_result") or {}).get("rule_based") or {}
    rep_rb = (stages.get("final_report") or {}).get("rule_based") or {}

    vtsr = hunt_rb.get("verified_task_ratio")
    sacct = ana_rb.get("seed_accountability_rate")
    gep = ana_rb.get("graph_expansion_precision")
    fttp = rep_rb.get("ttp_fidelity_to_analyst")
    unsup_add = rep_rb.get("unsupported_ttp_addition_ratio")

    # Inter-Agent Reasoning Faithfulness Index (IRFI):
    # Mean of (1) Hunter->Analyst Seed Accountability (SAR),
    #         (2) MITRE Graph Expansion Precision (GEP),
    #         (3) Analyst->Reporter Promoted TTP Fidelity * (1 - Unsupported Addition)
    irfi = None
    if all(isinstance(v, (int, float)) for v in (sacct, gep, fttp, unsup_add)):
        rep_clean_fidelity = float(fttp) * (1.0 - float(unsup_add))
        irfi = (float(sacct) + float(gep) + rep_clean_fidelity) / 3.0

    # Capsule Gate Acceptance Rate (CGAR) from ech_inline_audit.json
    gate_summary = ((aud.get("summary") or {}).get("gate") or {})
    status_rates = gate_summary.get("status_rates") or {}
    cgar = status_rates.get("ACCEPTED") if gate_summary.get("n") else None

    return {
        "cfg": config,
        "sc": scenario,
        "rep": repeat,
        "run_dir": str(run_dir),
        "app_ok": pol.get("appendix_detected"),
        "ioc_src": pol.get("source"),
        "ttp_src": pol.get("ttp_scoring_source", "section_4_mitre_table"),
        "p_t": l2.get("precision_ttps"),
        "r_t": l2.get("recall_ttps"),
        "f1_t": l2.get("f1_ttps"),
        "j_t": l2.get("jaccard_ttps"),
        "p_i": l2.get("precision_iocs"),
        "r_i": l2.get("recall_iocs"),
        "f1_i": l2.get("f1_iocs"),
        "j_i": l2.get("jaccard_iocs"),
        "sl2": sl2,
        "ucr_f": (ech.get("findings") or {}).get("unsupported_claim_rate"),
        "ucr_fw": (ech.get("forwarded_findings") or {}).get("unsupported_claim_rate"),
        "ucr_a": (ech.get("analysis") or {}).get("unsupported_claim_rate"),
        "ucr_r": (ech.get("report") or {}).get("unsupported_claim_rate"),
        "erv": (ech.get("findings") or {}).get("reference_validity"),
        "pc": (ech.get("report") or {}).get("provenance_completeness"),
        "icr": (ech.get("findings") or {}).get("irrelevant_citation_rate"),
        "vtsr": vtsr,
        "cgar": cgar,
        "sacct": sacct,
        "sret": ana_rb.get("seed_ttp_retention"),
        "gep": gep,
        "unsup_add": unsup_add,
        "fttp": fttp,
        "irfi": irfi,
        "ors": ors,
        "calls": om.get("llm_calls", 0),
        "tok_m": tok_m,
        "eta_ors": eta_ors,
        "eta_l2": eta_l2,
    }


def collect_rows(exp_name: str, experiments_root: Path, runs_root: Path) -> list[dict]:
    plan_path = experiments_root / exp_name / "plan.json"
    rows: list[dict] = []

    if plan_path.exists():
        plan = json.loads(plan_path.read_text(encoding="utf-8"))
        for item in plan.get("runs", []):
            folder = _find_latest_run_dir(runs_root, item["run_name"])
            if folder is not None:
                rows.append(
                    _load_run_metrics(
                        folder,
                        config=item["config"],
                        scenario=item["scenario"],
                        repeat=int(item.get("repeat", 1)),
                    )
                )
        return rows

    prefix = f"{exp_name}_"
    seen_keys: dict[tuple[str, str], Path] = {}
    for folder in sorted(runs_root.glob(f"{prefix}*")):
        if not folder.is_dir() or not (folder / "eval_report.json").exists():
            continue
        ev = json.loads((folder / "eval_report.json").read_text(encoding="utf-8"))
        scenario = (ev.get("metadata") or {}).get("scenario_key") or "UNKNOWN"
        tail = folder.name[len(prefix):]
        matched_cfg = next((c for c in CONFIG_ORDER if tail.startswith(c + "_")), tail.split("_S")[0])
        seen_keys[(matched_cfg, scenario)] = folder

    order_map = {cfg: idx for idx, cfg in enumerate(CONFIG_ORDER)}
    for (cfg, sc), folder in sorted(seen_keys.items(), key=lambda kv: (order_map.get(kv[0][0], 99), kv[0][1])):
        rows.append(_load_run_metrics(folder, config=cfg, scenario=sc, repeat=1))
    return rows


def _mean(values: list) -> float | None:
    clean = [float(v) for v in values if isinstance(v, (int, float))]
    return statistics.mean(clean) if clean else None


def _stdev(values: list) -> float | None:
    clean = [float(v) for v in values if isinstance(v, (int, float))]
    return statistics.stdev(clean) if len(clean) > 1 else None


def _mu_sigma_str(values: list, digits: int = 4) -> str:
    m = _mean(values)
    sd = _stdev(values)
    return f"{_fmt(m, digits)} ± {_fmt(sd, digits)}" if sd is not None else _fmt(m, digits)


def _consistency_rate(grp: list[dict], b1_by_sc: dict[str, dict], key: str, *, higher_is_better: bool = True) -> str:
    """Exact LaTeX definition: (1/K) * sum_{k=1}^K I(M(c, s_k) >= M(c_0, s_k)) [or <= for UCR]."""
    wins = 0
    compared = 0
    for g in grp:
        b1 = b1_by_sc.get(g["sc"])
        if not b1:
            continue
        val_c = g.get(key)
        val_0 = b1.get(key)
        if not isinstance(val_c, (int, float)) or not isinstance(val_0, (int, float)):
            continue
        compared += 1
        if (val_c >= val_0) if higher_is_better else (val_c <= val_0):
            wins += 1
    return f"{wins}/{compared} ({(100.0 * wins / compared):.0f}%)" if compared else "—"


def build_markdown_report(exp_name: str, rows: list[dict]) -> str:
    scenarios = sorted({r["sc"] for r in rows})
    multi_scenario = len(scenarios) > 1
    order_map = {cfg: idx for idx, cfg in enumerate(CONFIG_ORDER)}
    rows_sorted = sorted(rows, key=lambda r: (r["sc"], order_map.get(r["cfg"], 99), r["rep"]))

    lines: list[str] = []
    lines.append(f"# Tổng hợp Bảng Số liệu Thực nghiệm (`{exp_name}`)")
    lines.append("")
    lines.append(f"- **Số runs hoàn thành:** `{len(rows_sorted)}` | **Kịch bản:** `{', '.join(scenarios)}`")
    lines.append("")

    # 0. Scope Audit
    lines.append("## 0. Kiểm tra Vùng Chấm điểm (Metric Scope Audit)")
    lines.append("")
    lines.append("| Scenario | Config | `appendix_detected` | `ioc_source` | `ttp_source` | `seed_accountability` | `unsup_ttp_add` |")
    lines.append("| :--- | :--- | :---: | :---: | :---: | :---: | :---: |")
    for x in rows_sorted:
        lines.append(
            f"| `{x['sc']}` | `{x['cfg']}` | `{x['app_ok']}` | `{x['ioc_src']}` | "
            f"`{x['ttp_src']}` | {_fmt(x['sacct'])} | {_fmt(x['unsup_add'])} |"
        )
    lines.append("")

    # 1. RQ1 Table
    lines.append("## 1. BẢNG RQ1 — Hiệu năng Tái dựng TTP & IOC")
    lines.append("")
    sc_col = " Scenario |" if multi_scenario else ""
    sc_sep = " :---: |" if multi_scenario else ""
    lines.append(f"|{sc_col} Config | P_TTP ↑ | R_TTP ↑ | F1_TTP ↑ | J_TTP ↑ | P_IOC ↑ | R_IOC ↑ | F1_IOC ↑ | S_L2 (/10) ↑ |")
    lines.append(f"|{sc_sep} :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
    for x in rows_sorted:
        prefix = f" `{x['sc']}` |" if multi_scenario else ""
        lines.append(
            f"|{prefix} `{x['cfg']}` | {_fmt(x['p_t'])} | {_fmt(x['r_t'])} | {_fmt(x['f1_t'])} | "
            f"{_fmt(x['j_t'])} | {_fmt(x['p_i'])} | {_fmt(x['r_i'])} | {_fmt(x['f1_i'])} | {_fmt(x['sl2'], 2)} |"
        )
    lines.append("")

    # 2. RQ2 Table
    lines.append("## 2. BẢNG RQ2 — Bảo toàn Bằng chứng & Chống Trôi dạt qua Handoff")
    lines.append("")
    lines.append(
        f"|{sc_col} Config | UCR_find ↓ | UCR_fwd ↓ | UCR_ana ↓ | UCR_rep ↓ | "
        "ERV_find ↑ | PC_rep ↑ | ICR_find ↓ | F_TTP ↑ | ORS (/10) ↑ |"
    )
    lines.append(f"|{sc_sep} :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
    for x in rows_sorted:
        prefix = f" `{x['sc']}` |" if multi_scenario else ""
        lines.append(
            f"|{prefix} `{x['sc'] if False else x['cfg']}` | {_fmt(x['ucr_f'])} | {_fmt(x['ucr_fw'])} | {_fmt(x['ucr_a'])} | "
            f"{_fmt(x['ucr_r'])} | {_fmt(x['erv'])} | {_fmt(x['pc'])} | {_fmt(x['icr'])} | "
            f"{_fmt(x['fttp'])} | {_fmt(x['ors'])} |"
        )
    lines.append("")

    # 3. RQ3 Table (Redesigned: Adaptive Orchestration Viability, Reasoning Faithfulness & Cross-Scenario Stability)
    lines.append("## 3. BẢNG RQ3 — Hiệu quả Điều phối Thích ứng, Trung thực Suy luận & Độ Ổn định Xuyên Kịch bản")
    lines.append("")
    if not multi_scenario:
        lines.append(
            "| Config | CGAR ↑ *(Capsule Accept)* | VTSR ↑ *(Task Survival)* | IRFI ↑ *(Reasoning Faithfulness)* | "
            "LLM Calls ↓ | Tokens (M) ↓ | η_reason (ORS/1M Tok) ↑ | η_L2 (S_L2/1M Tok) ↑ |"
        )
        lines.append("| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
        for x in rows_sorted:
            lines.append(
                f"| `{x['cfg']}` | {_fmt(x['cgar'])} | {_fmt(x['vtsr'])} | {_fmt(x['irfi'])} | "
                f"{x['calls']} | {_fmt(x['tok_m'], 3)} | {_fmt(x['eta_ors'], 3)} | {_fmt(x['eta_l2'], 3)} |"
            )
    else:
        by_cfg: dict[str, list[dict]] = {}
        b1_by_sc: dict[str, dict] = {}
        for x in rows_sorted:
            by_cfg.setdefault(x["cfg"], []).append(x)
            if x["cfg"] == "B1_structured_capsule":
                b1_by_sc[x["sc"]] = x

        lines.append("### 3a. Ngân sách Suy luận & Hiệu suất trên mỗi Triệu Token")
        lines.append("")
        lines.append(
            "| Config | Mean CGAR ↑ | Mean VTSR ↑ | Mean IRFI ↑ | Mean Calls ↓ | Mean Tokens (M) ↓ | "
            "Mean η_reason (ORS/1M Tok) ↑ | Mean η_L2 (S_L2/1M Tok) ↑ |"
        )
        lines.append("| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
        for cfg in sorted(by_cfg, key=lambda c: order_map.get(c, 99)):
            grp = by_cfg[cfg]
            m_cgar = _mean([g["cgar"] for g in grp])
            m_vtsr = _mean([g["vtsr"] for g in grp])
            m_irfi = _mean([g["irfi"] for g in grp])
            m_calls = _mean([g["calls"] for g in grp])
            m_tok = _mean([g["tok_m"] for g in grp])
            m_eta_ors = _mean([g["eta_ors"] for g in grp])
            m_eta_l2 = _mean([g["eta_l2"] for g in grp])
            lines.append(
                f"| `{cfg}` | {_fmt(m_cgar)} | {_fmt(m_vtsr)} | {_fmt(m_irfi)} | "
                f"{_fmt(m_calls, 1)} | {_fmt(m_tok, 3)} | {_fmt(m_eta_ors, 3)} | {_fmt(m_eta_l2, 3)} |"
            )

        lines.append("")
        lines.append("### 3b. Độ Ổn định Xuyên Kịch bản (`Cross-Scenario Stability`, so với `c0 = B1_structured_capsule`)")
        lines.append("")
        lines.append(
            "| Config | ORS (μ ± σ_cross) | CR_ORS | S_L2 (μ ± σ_cross) | CR_S_L2 | "
            "F1_TTP (μ ± σ_cross) | CR_F1_TTP | UCR_rep (μ ± σ_cross) | CR_UCR_rep |"
        )
        lines.append("| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |")
        for cfg in sorted(by_cfg, key=lambda c: order_map.get(c, 99)):
            grp = by_cfg[cfg]
            ors_ms = _mu_sigma_str([g["ors"] for g in grp], 2)
            sl2_ms = _mu_sigma_str([g["sl2"] for g in grp], 2)
            f1t_ms = _mu_sigma_str([g["f1_t"] for g in grp], 4)
            ucr_ms = _mu_sigma_str([g["ucr_r"] for g in grp], 4)

            if cfg == "B1_structured_capsule":
                cr_ors = cr_sl2 = cr_f1t = cr_ucr = "— (c0)"
            elif not b1_by_sc:
                cr_ors = cr_sl2 = cr_f1t = cr_ucr = "—"
            else:
                cr_ors = _consistency_rate(grp, b1_by_sc, "ors", higher_is_better=True)
                cr_sl2 = _consistency_rate(grp, b1_by_sc, "sl2", higher_is_better=True)
                cr_f1t = _consistency_rate(grp, b1_by_sc, "f1_t", higher_is_better=True)
                cr_ucr = _consistency_rate(grp, b1_by_sc, "ucr_r", higher_is_better=False)

            lines.append(
                f"| `{cfg}` | {ors_ms} | {cr_ors} | {sl2_ms} | {cr_sl2} | "
                f"{f1t_ms} | {cr_f1t} | {ucr_ms} | {cr_ucr} |"
            )

    lines.append("")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Summarize finished EP-HARNESS runs into RQ1, RQ2, and RQ3 Markdown tables."
    )
    parser.add_argument(
        "--name",
        default="pilot5_S23",
        help="Experiment name under experiments/<name>/plan.json (default: pilot5_S23).",
    )
    parser.add_argument(
        "--experiments-dir",
        default="experiments",
        help="Root directory containing <name>/plan.json (default: experiments).",
    )
    parser.add_argument(
        "--runs-dir",
        default="runs",
        help="Root directory containing finished run folders (default: runs).",
    )
    parser.add_argument(
        "--out",
        default=None,
        help="Optional output Markdown file path (default: experiments/<name>/rq_tables.md).",
    )
    args = parser.parse_args(argv)

    exp_root = Path(args.experiments_dir)
    runs_root = Path(args.runs_dir)
    rows = collect_rows(args.name, exp_root, runs_root)
    if not rows:
        print(f"[!] Không tìm thấy run nào đã hoàn tất (có eval_report.json) cho '{args.name}' trong '{runs_root}'.")
        return 1

    md = build_markdown_report(args.name, rows)
    out_path = Path(args.out) if args.out else (exp_root / args.name / "rq_tables.md")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(md, encoding="utf-8")

    print(md)
    print(f"[+] Đã xuất trọn bộ bảng RQ1, RQ2, RQ3 ra file: {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
