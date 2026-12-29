"""Non-parametric paired statistical tests (N=55 hunting tasks) and S23 R=3 SNR evaluator.

Operates strictly outside `ep_harness/` and `src/` so `harness_sha256` (`4d446ef940373089`)
remains 100% frozen.

1. Part A (0 API calls): Scores all 55 paired `(scenario, task_id)` observations
   (5 scenarios x 11 DAG tasks) across the 25 primary runs in parallel across 5 CPU cores
   using `ep_harness.measurement._Instrument` (sharing pre-warmed event entity/DF caches
   per scenario), running Exact Binomial McNemar's tests and Paired Wilcoxon Signed-Rank
   tests with Rank-Biserial effect sizes and Holm-Bonferroni correction.
2. Part B (auto-detects `experiments/var3_S23`): Computes intra-scenario mean, stdev
   (`sigma_intra`), pooled stdev, and Signal-to-Noise Ratio (`SNR = |Delta| / sigma_pooled`)
   across `R=3` repeats of `B0_masoc` and `Full_ep_harness` on `S23`.
"""

from __future__ import annotations

import concurrent.futures
import json
import math
import statistics
import sys
import time
from pathlib import Path

from scipy import stats

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from ep_harness.manifest import HarnessManifest
from ep_harness.measurement import _Instrument, _metrics
import summarize_rq_tables as srt


SCENARIOS = ("S23", "S20", "S11", "S16", "S07")
CONFIGS = ("B0_masoc", "B1_structured_capsule", "L1_gate", "L2_semantic", "Full_ep_harness")


def _score_one_scenario(sc: str) -> tuple[str, dict[str, dict[str, dict]], float]:
    """Score all 5 configs of a single scenario sharing one pre-warmed event entity/DF cache."""
    t0 = time.perf_counter()
    rows = {r["cfg"]: Path(r["run_dir"]) for r in srt.collect_rows(f"pilot5_{sc}", Path("experiments"), Path("runs"))}

    # Load scenario evidence_store once and pre-warm event entities & vocabulary
    first_estore = json.loads((rows["Full_ep_harness"] / "evidence_store.json").read_text(encoding="utf-8"))
    warm_inst = _Instrument(first_estore)
    warm_inst.verifier.vocabulary()
    shared_entities = warm_inst.verifier._entities
    shared_vocab = warm_inst.verifier._vocabulary
    shared_df = warm_inst.verifier._df

    sc_out: dict[str, dict[str, dict]] = {c: {} for c in CONFIGS}
    # Score cited configs first (fast, populates shared_df), then B0_masoc
    ordered_cfgs = ("Full_ep_harness", "L2_semantic", "L1_gate", "B1_structured_capsule", "B0_masoc")
    for cfg in ordered_cfgs:
        rdir = rows[cfg]
        estore = json.loads((rdir / "evidence_store.json").read_text(encoding="utf-8"))
        hres = json.loads((rdir / "soc_hunt_results.json").read_text(encoding="utf-8"))

        verified_caps_by_task: dict[str, dict] = {}
        ledger_path = rdir / "ech_ledger.jsonl"
        if ledger_path.exists():
            with ledger_path.open(encoding="utf-8") as fh:
                for line in fh:
                    entry = json.loads(line)
                    if entry.get("type") == "capsule":
                        cap = entry["record"]["capsule"]
                        if cap.get("kind") == "VERIFIED" and cap.get("task_id"):
                            verified_caps_by_task[cap["task_id"]] = cap

        inst = _Instrument(estore)
        inst.verifier._entities = shared_entities
        inst.verifier._vocabulary = shared_vocab
        inst.verifier._df = shared_df

        for item in hres:
            tid = str(item.get("task_id", "")).strip()
            is_ver = item.get("status") == "Verified"
            checked = inst.finding(tid, str(item.get("result", "") or ""), is_verified=is_ver)
            m = _metrics(checked)

            verdicts = m.get("verdicts") or {}
            sup_count = int(verdicts.get("SUPPORTED", 0))
            fwd_sup_count = sup_count if is_ver else 0

            fwd_icr = m["irrelevant_citation_rate"] if m["irrelevant_citation_rate"] is not None else 0.0
            if is_ver and tid in verified_caps_by_task:
                vcap_claims = verified_caps_by_task[tid].get("claims") or []
                irr_rem = 0
                rel_rem = 0
                for c_obj, v_obj, _, _ in checked:
                    matching = [vc for vc in vcap_claims if vc.get("claim_id") == c_obj.claim_id]
                    if matching:
                        kept_eids = set(matching[0].get("event_ids") or ())
                        rel_rem += sum(1 for e in v_obj.relevant_events if e in kept_eids)
                        irr_rem += sum(1 for e in v_obj.irrelevant_events if e in kept_eids)
                fwd_icr = round(irr_rem / (rel_rem + irr_rem), 4) if (rel_rem + irr_rem) > 0 else 0.0
            elif not is_ver:
                fwd_icr = 0.0

            sc_out[cfg][tid] = {
                "scenario": sc,
                "task_id": tid,
                "status": str(item.get("status", "")),
                "verified": 1 if is_ver else 0,
                "claims_total": int(m["claims"]),
                "supported_claims": sup_count,
                "forwarded_supported_claims": fwd_sup_count,
                "ucr": float(m["unsupported_claim_rate"]) if m["unsupported_claim_rate"] is not None else 0.0,
                "icr_raw": float(m["irrelevant_citation_rate"]) if m["irrelevant_citation_rate"] is not None else 0.0,
                "icr_forwarded": float(fwd_icr),
                "erv": float(m["reference_validity"]) if m["reference_validity"] is not None else 1.0,
            }
    return sc, sc_out, round(time.perf_counter() - t0, 2)


def _extract_task_table_parallel() -> dict[str, dict[tuple[str, str], dict]]:
    by_cfg: dict[str, dict[tuple[str, str], dict]] = {c: {} for c in CONFIGS}
    print("[Part A] Scoring 55 paired tasks across 25 runs in parallel (5 workers, 0 API calls)...", flush=True)
    with concurrent.futures.ProcessPoolExecutor(max_workers=5) as pool:
        futures = {pool.submit(_score_one_scenario, sc): sc for sc in SCENARIOS}
        done_cnt = 0
        for fut in concurrent.futures.as_completed(futures):
            sc, sc_out, secs = fut.result()
            done_cnt += 1
            print(f"  [{done_cnt}/5] Finished {sc} (5 configs x 11 tasks) in {secs:.2f}s", flush=True)
            for cfg in CONFIGS:
                for tid, tmetrics in sc_out[cfg].items():
                    by_cfg[cfg][(sc, tid)] = tmetrics
    return by_cfg


def _mcnemar_exact(vec_a: list[int], vec_b: list[int], label_a: str, label_b: str) -> dict:
    assert len(vec_a) == len(vec_b)
    n11 = sum(1 for a, b in zip(vec_a, vec_b) if a == 1 and b == 1)
    n10 = sum(1 for a, b in zip(vec_a, vec_b) if a == 1 and b == 0)
    n01 = sum(1 for a, b in zip(vec_a, vec_b) if a == 0 and b == 1)
    n00 = sum(1 for a, b in zip(vec_a, vec_b) if a == 0 and b == 0)
    discordant = n10 + n01
    p_val = 1.0 if discordant == 0 else float(stats.binomtest(n10, discordant, 0.5, alternative="two-sided").pvalue)
    odds_ratio = ((n10 + 0.5) / (n01 + 0.5)) if (n10 == 0 or n01 == 0) else (n10 / n01)
    return {
        "test": "Exact McNemar",
        "comparison": f"{label_a} vs. {label_b}",
        "n_pairs": len(vec_a),
        "rate_a": round(sum(vec_a) / len(vec_a), 4),
        "rate_b": round(sum(vec_b) / len(vec_b), 4),
        "contingency_2x2": {"n11_both_pass": n11, "n10_a_only": n10, "n01_b_only": n01, "n00_both_fail": n00},
        "discordant_pairs": discordant,
        "odds_ratio_a_over_b": round(odds_ratio, 2),
        "p_value_raw": p_val,
    }


def _wilcoxon_paired(vec_a: list[float], vec_b: list[float], metric_name: str, label_a: str, label_b: str) -> dict:
    assert len(vec_a) == len(vec_b)
    diffs = [a - b for a, b in zip(vec_a, vec_b)]
    nonzero = [d for d in diffs if abs(d) > 1e-12]
    n_nonzero = len(nonzero)
    if n_nonzero == 0:
        return {
            "test": "Paired Wilcoxon Signed-Rank",
            "metric": metric_name,
            "comparison": f"{label_a} vs. {label_b}",
            "n_pairs": len(vec_a),
            "n_nonzero_pairs": 0,
            "mean_a": round(statistics.mean(vec_a), 4),
            "median_a": round(statistics.median(vec_a), 4),
            "mean_b": round(statistics.mean(vec_b), 4),
            "median_b": round(statistics.median(vec_b), 4),
            "mean_diff_a_minus_b": 0.0,
            "w_statistic": 0.0,
            "rank_biserial_r": 0.0,
            "p_value_raw": 1.0,
        }

    res = stats.wilcoxon(vec_a, vec_b, zero_method="wilcox", alternative="two-sided")
    abs_diffs = [abs(d) for d in nonzero]
    ranks = stats.rankdata(abs_diffs, method="average")
    w_plus = float(sum(rk for rk, d in zip(ranks, nonzero) if d > 0))
    w_minus = float(sum(rk for rk, d in zip(ranks, nonzero) if d < 0))
    total_rank = w_plus + w_minus
    r_rb = (w_plus - w_minus) / total_rank if total_rank > 0 else 0.0

    return {
        "test": "Paired Wilcoxon Signed-Rank",
        "metric": metric_name,
        "comparison": f"{label_a} vs. {label_b}",
        "n_pairs": len(vec_a),
        "n_nonzero_pairs": n_nonzero,
        "mean_a": round(statistics.mean(vec_a), 4),
        "sd_a": round(statistics.stdev(vec_a), 4),
        "median_a": round(statistics.median(vec_a), 4),
        "mean_b": round(statistics.mean(vec_b), 4),
        "sd_b": round(statistics.stdev(vec_b), 4),
        "median_b": round(statistics.median(vec_b), 4),
        "mean_diff_a_minus_b": round(statistics.mean(diffs), 4),
        "w_statistic": round(float(res.statistic), 2),
        "w_plus": round(w_plus, 2),
        "w_minus": round(w_minus, 2),
        "rank_biserial_r": round(r_rb, 4),
        "p_value_raw": float(res.pvalue),
    }


def _holm_bonferroni(tests: list[dict]) -> list[dict]:
    m = len(tests)
    indexed = sorted(enumerate(tests), key=lambda x: x[1]["p_value_raw"])
    running_max = 0.0
    for rank_idx, (orig_idx, item) in enumerate(indexed):
        adj = min(1.0, item["p_value_raw"] * (m - rank_idx))
        running_max = max(running_max, adj)
        tests[orig_idx]["p_value_holm"] = running_max
        tests[orig_idx]["significant_0_01"] = running_max < 0.01
        tests[orig_idx]["significant_0_001"] = running_max < 0.001
    return tests


def _evaluate_var3_s23() -> dict:
    plan_path = Path("experiments/var3_S23/plan.json")
    if not plan_path.exists():
        return {"status": "not_initialized"}

    plan = json.loads(plan_path.read_text(encoding="utf-8"))
    runs_root = Path("runs")
    by_cfg: dict[str, list[dict]] = {}
    for r in plan.get("runs", []):
        cfg = r["config"]
        rname = r["run_name"]
        found = sorted(f for f in runs_root.glob(f"{rname}_*") if (f / "eval_report.json").exists())
        if found:
            metrics = srt._load_run_metrics(found[-1], cfg, "S23", int(r["repeat"]))
            by_cfg.setdefault(cfg, []).append(metrics)

    summary = {"status": "partial", "configs": {}}
    all_done = True
    for cfg in ("B0_masoc", "Full_ep_harness"):
        items = by_cfg.get(cfg, [])
        if len(items) < 3:
            all_done = False
        cfg_stats = {"finished_repeats": len(items), "run_dirs": [x["run_dir"] for x in items], "metrics": {}}
        for key in ("f1_t", "f1_i", "sl2", "ucr_f", "ucr_fw", "icr", "ors", "tok_m", "vtsr"):
            vals = [float(x[key]) for x in items if isinstance(x.get(key), (int, float))]
            cfg_stats["metrics"][key] = {
                "values": [round(v, 4) for v in vals],
                "mean": round(statistics.mean(vals), 4) if vals else None,
                "sigma_intra": round(statistics.stdev(vals), 4) if len(vals) > 1 else None,
            }
        summary["configs"][cfg] = cfg_stats

    if all_done:
        summary["status"] = "completed_R3"
        snr_table = {}
        for key in ("f1_t", "f1_i", "sl2", "ucr_f", "icr", "ors"):
            m_b0 = summary["configs"]["B0_masoc"]["metrics"][key]
            m_fu = summary["configs"]["Full_ep_harness"]["metrics"][key]
            s_b0 = m_b0["sigma_intra"] or 0.0
            s_fu = m_fu["sigma_intra"] or 0.0
            pooled = math.sqrt((s_b0 ** 2 + s_fu ** 2) / 2.0)
            delta = abs((m_fu["mean"] or 0.0) - (m_b0["mean"] or 0.0))
            snr = (delta / pooled) if pooled > 1e-12 else float("inf")
            snr_table[key] = {
                "delta_abs": round(delta, 4),
                "sigma_b0": round(s_b0, 4),
                "sigma_full": round(s_fu, 4),
                "sigma_pooled": round(pooled, 4),
                "snr_delta_over_sigma_pooled": round(snr, 2) if math.isfinite(snr) else "inf",
                "passes_2sigma": delta > 2.0 * pooled,
                "full_tighter_variance": s_fu < s_b0,
            }
        summary["snr_comparison"] = snr_table
    return summary


def _fmt_p(p: float) -> str:
    return f"{p:.2e}" if p < 1e-4 else f"{p:.4f}"


def _write_markdown(tests: list[dict], var3: dict, out_md: Path) -> None:
    lines = [
        "# Kiểm định Thống kê Ghép đôi (`N = 55` Tác vụ Hunting) & Phương sai Nội kịch bản `S23` (`R = 3`)",
        "",
        "## 1. Kiểm định Phi tham số trên `N = 55` Cặp Tác vụ Hunting (`5 Kịch bản × 11 Tác vụ DAG`)",
        "",
        "| Kiểm định | Chỉ số / Biến số | So sánh (`A vs. B`) | `N` (Cặp khác 0) | Trung bình `A` vs. `B` | Thống kê (`W` / `2×2`) | Hiệu ứng (`OR` / `r_rb`) | `p_raw` | `p_Holm` | Ý nghĩa |",
        "| :--- | :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |",
    ]
    for t in tests:
        if t["test"] == "Exact McNemar":
            c = t["contingency_2x2"]
            stat_str = f"`({c['n11_both_pass']}, {c['n10_a_only']}; {c['n01_b_only']}, {c['n00_both_fail']})`"
            eff_str = f"`OR = {t['odds_ratio_a_over_b']}`"
            n_str = f"{t['n_pairs']} (`d={t['discordant_pairs']}`)"
            mean_str = f"`{t['rate_a']:.4f}` vs `{t['rate_b']:.4f}`"
            m_name = "Verified Branch Survival (`VTSR`)"
        else:
            stat_str = f"`W = {t['w_statistic']}`"
            eff_str = f"`r_rb = {t['rank_biserial_r']:+.3f}`"
            n_str = f"{t['n_pairs']} (`{t['n_nonzero_pairs']}`)"
            mean_str = f"`{t['mean_a']:.4f}` vs `{t['mean_b']:.4f}`"
            m_name = t["metric"]
        sig = "`p < 0.001` (***)" if t["significant_0_001"] else ("`p < 0.01` (**)" if t["significant_0_01"] else "ns")
        lines.append(
            f"| {t['test']} | {m_name} | `{t['comparison']}` | {n_str} | {mean_str} | {stat_str} | {eff_str} | `{_fmt_p(t['p_value_raw'])}` | **`{_fmt_p(t['p_value_holm'])}`** | {sig} |"
        )

    lines.extend(["", "## 2. Trạng thái Thực nghiệm Phương sai Nội kịch bản `var3_S23` (`R = 3`)", ""])
    lines.append(f"- **Trạng thái hiện tại:** `{var3['status']}`")
    for cfg, cdata in var3.get("configs", {}).items():
        lines.append(f"- **`{cfg}`:** Đã hoàn thành `{cdata['finished_repeats']}/3` lần chạy.")
    if var3.get("status") == "completed_R3":
        lines.extend([
            "",
            "| Chỉ số | `B0_masoc` (`μ ± σ_intra`) | `Full_ep_harness` (`μ ± σ_intra`) | `|Δ|` | `σ_pooled` | `SNR = |Δ| / σ_pooled` | `|Δ| > 2σ`? |",
            "| :--- | :---: | :---: | :---: | :---: | :---: | :---: |",
        ])
        for key, srow in var3["snr_comparison"].items():
            mb0 = var3["configs"]["B0_masoc"]["metrics"][key]
            mfu = var3["configs"]["Full_ep_harness"]["metrics"][key]
            lines.append(
                f"| `{key}` | `{mb0['mean']:.4f} ± {mb0['sigma_intra']:.4f}` | `{mfu['mean']:.4f} ± {mfu['sigma_intra']:.4f}` | `{srow['delta_abs']:.4f}` | `{srow['sigma_pooled']:.4f}` | **`{srow['snr_delta_over_sigma_pooled']}x`** | `{srow['passes_2sigma']}` |"
            )

    out_md.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> None:
    t_start = time.perf_counter()
    fp = HarnessManifest.load("ep_harness/harness.json").fingerprint()["harness_sha256"][:16]
    assert fp == "4d446ef940373089", f"Unexpected harness fingerprint: {fp}"

    by_cfg = _extract_task_table_parallel()
    keys = sorted(by_cfg["Full_ep_harness"].keys())
    assert len(keys) == 55, f"Expected 55 paired tasks, got {len(keys)}"

    def vec(cfg: str, field: str) -> list:
        return [by_cfg[cfg][k][field] for k in keys]

    tests = [
        _mcnemar_exact(vec("Full_ep_harness", "verified"), vec("L2_semantic", "verified"), "Full_ep_harness", "L2_semantic"),
        _mcnemar_exact(vec("Full_ep_harness", "verified"), vec("L1_gate", "verified"), "Full_ep_harness", "L1_gate"),
        _wilcoxon_paired(vec("Full_ep_harness", "ucr"), vec("B0_masoc", "ucr"), "Task UCR (Unsupported Claim Rate ↓)", "Full_ep_harness", "B0_masoc"),
        _wilcoxon_paired(vec("Full_ep_harness", "icr_forwarded"), vec("B0_masoc", "icr_forwarded"), "Forwarded Task ICR (Irrelevant Citation Rate ↓)", "Full_ep_harness", "B0_masoc"),
        _wilcoxon_paired(vec("Full_ep_harness", "icr_raw"), vec("B0_masoc", "icr_raw"), "Pre-Filter Task ICR (Finding Irrelevant Citation Rate ↓)", "Full_ep_harness", "B0_masoc"),
        _wilcoxon_paired(vec("Full_ep_harness", "forwarded_supported_claims"), vec("L2_semantic", "forwarded_supported_claims"), "Forwarded SUPPORTED Claims per Task ↑", "Full_ep_harness", "L2_semantic"),
        _wilcoxon_paired(vec("Full_ep_harness", "forwarded_supported_claims"), vec("L1_gate", "forwarded_supported_claims"), "Forwarded SUPPORTED Claims per Task ↑", "Full_ep_harness", "L1_gate"),
    ]
    _holm_bonferroni(tests)

    var3 = _evaluate_var3_s23()
    payload = {
        "harness_sha256": fp,
        "elapsed_seconds": round(time.perf_counter() - t_start, 2),
        "n_paired_tasks": len(keys),
        "scenarios": list(SCENARIOS),
        "paired_tests_55_tasks": tests,
        "var3_s23_intra_variance": var3,
    }

    out_json = Path("experiments/statistical_tests_55tasks.json")
    out_md = Path("experiments/statistical_tests_55tasks.md")
    out_json.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    _write_markdown(tests, var3, out_md)
    print(f"\n[DONE in {payload['elapsed_seconds']}s] Saved {out_json} & {out_md}\n", flush=True)
    print(out_md.read_text(encoding="utf-8"), flush=True)


if __name__ == "__main__":
    main()
