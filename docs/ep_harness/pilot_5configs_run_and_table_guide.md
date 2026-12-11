# Hướng dẫn Chạy Pilot 1 Kịch bản qua 5 Cấu hình & Lập Bảng Số liệu Báo cáo Giảng viên

Tài liệu này cung cấp:
1. **Script PowerShell chạy thử nghiệm 1 kịch bản qua trọn bộ 5 cấu hình** (`B0_masoc`, `B1_structured_capsule`, `L1_gate`, `L2_semantic`, `Full_ep_harness`) trên mô hình đồng nhất **DeepSeek V4 Flash**.
2. **Ánh xạ chính xác từng Metric của RQ1 – RQ2 – RQ3 vào đường dẫn JSON** trong thư mục kết quả `runs/<run_id>/`.
3. **Mẫu 3 Bảng Số liệu chuẩn** để gửi giảng viên hướng dẫn kèm **Script Python tự động gom bảng (1-click)**.

---

## 1. Script Chạy 1 Kịch bản qua 5 Cấu hình (`run_pilot_5configs_deepseek.ps1`)

Trước khi chạy toàn bộ ma trận 25 runs, bạn chạy thử **1 kịch bản đại diện** (mặc định là `S23` hoặc `S20` — hai kịch bản nhẹ ~207 KB) qua đủ 5 bậc thang cấu hình để có ngay bộ số liệu 5 dòng đối chứng gửi giảng viên duyệt.

> **2 Lưu ý Bắt buộc Trước khi Chạy trên Máy Cộng sự:**
> 1. **Trần Output Tokens (`AGENT_MAX_TOKENS = 32768`):** Trên `deepseek-v4-flash` (`deepseek-flash`), khi bỏ trống `max_tokens` ở chế độ `thinking: disabled`, API mặc định áp trần **8K (`8192` tokens $\approx$ 21.000–24.000 ký tự tiếng Việt + mã băm)** — đây chính là điểm cắt cụt `FINAL_REPORT_SOC.md` ngay giữa Mục 7 và cắt cụt `analyst_result.md` ở cuối Mục 5 trong đợt chạy thử trước! Trong khi đó, `deepseek-v4-flash` cho phép nâng `max_tokens` tối đa tới **384K (`393,216` tokens)**. Script dưới đây đã nâng `AGENT_MAX_TOKENS = 32768` (32K — chỉ là trần an toàn, model viết xong Mục 8 tự dừng nên không tốn thêm token thừa, đồng thời bao trọn cả các kịch bản lớn như `S07`, `S16`).
> 2. **Đồng bộ Code & Kiểm tra Windows Application Control (WDAC):** Đảm bảo máy chạy đã `git pull` đầy đủ các commit mới nhất (bao gồm bản vá chuẩn hóa chuỗi `R3` trong `ContractGate`, tách biệt vùng chấm điểm Mục 4 TTP / Mục 8 IOC Appendix, và `seed_accountability_rate` trong `ORS`). Bước `[CHECK]` sẽ test nạp `scipy.spatial`, `sentence_transformers`, `chromadb` ngay từ đầu để phát hiện sớm nếu Windows chặn DLL (`.pyd`) trong `.venv`.
> 3. **Kiểm tra tên định danh Model:** Chạy nhanh `python model_deepseek_check.py` nếu cần đối chiếu chuỗi `model_id` trên endpoint DeepSeek (`deepseek-v4-flash` hoặc `deepseek-flash`).

Bạn có thể lưu đoạn mã dưới đây thành file `run_pilot_5configs_deepseek.ps1` ở thư mục gốc dự án (đã được tạo sẵn tại [run_pilot_5configs_deepseek.ps1](file:///d:/Nam4/KLTN/Project/EP-HARNESS-Evidence-preserving-agent-harness-framework-for-MA-SOC-in-APT/run_pilot_5configs_deepseek.ps1)) và chạy bằng lệnh `.\run_pilot_5configs_deepseek.ps1`:

```powershell
$ErrorActionPreference = "Stop"

# ==============================================================================
# 0. CẤU HÌNH KỊCH BẢN PILOT & MODEL ĐỒNG NHẤT (Sửa tại đây nếu cần)
# ==============================================================================
$SCENARIO   = "S23"                   # Chọn 1 trong 5 kịch bản: "S20", "S23", "S11", "S16", "S07"
$PROVIDER   = "deepseek"
$MODEL_ID   = "deepseek-v4-flash"     # Đổi đúng model_id từ model_deepseek_check.py nếu khác tên
$MAX_TOKENS = "32768"                 # Mở trần 32K (vượt mức mặc định 8K của DeepSeek V4 Flash, tối đa API hỗ trợ 384K)
$EXP_NAME   = "pilot5_${SCENARIO}"

$CONFIGS = @(
    "B0_masoc",
    "B1_structured_capsule",
    "L1_gate",
    "L2_semantic",
    "Full_ep_harness"
)

Write-Host "======================================================================" -ForegroundColor Cyan
Write-Host "[PILOT] Scenario: $SCENARIO | 5 Configs | Model: $PROVIDER / $MODEL_ID (max_tokens=$MAX_TOKENS)" -ForegroundColor Cyan
Write-Host "======================================================================" -ForegroundColor Cyan

# 1. Khóa đồng nhất LLM & max_tokens=32768 cho toàn bộ các vai trò Agent (ghi đè mọi thiết lập trong .env)
$env:AGENT_LLM_PROVIDER = $PROVIDER
$env:AGENT_MODEL = $MODEL_ID
$env:AGENT_MAX_TOKENS = $MAX_TOKENS
$env:DEEPSEEK_THINKING_MODE = "disabled"

$roles = @(
    "COORDINATOR",
    "HUNTER",
    "VERIFIER",
    "ANALYST",
    "REPORTER",
    "TOOLS",
    "DEBATE_FEEDBACK",
    "DEBATE_JUDGE"
)
foreach ($role in $roles) {
    Set-Item -Path "Env:${role}_LLM_PROVIDER" -Value $PROVIDER
    Set-Item -Path "Env:${role}_MODEL" -Value $MODEL_ID
    Set-Item -Path "Env:${role}_MAX_TOKENS" -Value $MAX_TOKENS
}

# 2. Cố định các công tắc tầng điều phối MA-SOC nền tảng
$env:COLLABORATION_STRATEGY = "hierarchical"
$env:PROMPT_TECHNIQUE = "role_based_zero_shot"
$env:ENABLE_DAG_ORCHESTRATOR = "true"
$env:ENABLE_IOC_CURATOR = "true"
$env:ENABLE_TTP_RELATIONS_GRAPH = "true"
$env:ENABLE_MITRE_MAPPER = "true"
$env:ENABLE_LLM_REASONING_JUDGE = "false"

# 3. Kiểm tra nạp thư viện gốc (scipy/sentence_transformers/chromadb) & snapshot LLM (không tốn API call)
Write-Host "`n[CHECK] Kiểm tra thư viện gốc & xác nhận cấu hình LLM đồng nhất:" -ForegroundColor Yellow
python -c "import scipy.spatial, sentence_transformers, chromadb; import json; from agents.llm_config import get_llm_config_snapshot; print(json.dumps(get_llm_config_snapshot(['coordinator','hunter','verifier','analyst','reporter','tools']), indent=2))"

# 4. Xem trước kế hoạch 5 runs (Dry-run)
Write-Host "`n[PLAN] Lập kế hoạch 5 runs cho kịch bản $SCENARIO..." -ForegroundColor Yellow
python -m ep_harness.experiments plan `
    --name $EXP_NAME `
    --configs $CONFIGS `
    --scenarios $SCENARIO `
    --repeats 1

# 5. Thực thi tuần tự 5 cấu hình (tự động lưu resume nếu hết quota giữa chừng)
Write-Host "`n[RUN] Bắt đầu thực thi 5 cấu hình trên kịch bản $SCENARIO..." -ForegroundColor Green
python -m ep_harness.experiments run `
    --name $EXP_NAME `
    --configs $CONFIGS `
    --scenarios $SCENARIO `
    --repeats 1 `
    --execute

# 6. Xuất bảng tóm tắt nhanh & gom trọn bộ 3 bảng RQ1, RQ2, RQ3 ra experiments/$EXP_NAME/rq_tables.md
Write-Host "`n[SUMMARY] Tổng hợp sơ bộ & xuất bảng RQ1-RQ2-RQ3:" -ForegroundColor Cyan
python -m ep_harness.experiments summarize --name $EXP_NAME
python summarize_rq_tables.py --name $EXP_NAME
```

> **Mẹo Resume an toàn:** Nếu đang chạy tới cấu hình thứ 3 hoặc thứ 4 mà gặp giới hạn hạn mức ngày (mã thoát `75`), bạn chỉ cần chạy lại đúng lệnh `.\run_pilot_5configs_deepseek.ps1` (không có cờ `--no-resume`) — hệ thống sẽ tự động bỏ qua các cấu hình đã có `eval_report.json` và chạy tiếp cấu hình còn dở!

---

## 2. Hướng dẫn Đọc File JSON & Lập 3 Bảng Số liệu Tương ứng với RQ1, RQ2, RQ3

Sau khi chạy xong 5 cấu hình cho kịch bản (ví dụ `S23`), trong thư mục `runs/` sẽ có 5 thư mục con dạng `pilot5_S23_<Config>_S23_r1_<timestamp>/`. Trong mỗi thư mục con có **3 file JSON chứa toàn bộ số liệu** tương ứng với 3 Câu hỏi Nghiên cứu:

### 2.1. Bảng 1 — Kết quả Thực nghiệm RQ1 (Hiệu năng Tái dựng TTP & IOC)
* **Nguồn dữ liệu:** File `eval_report.json` $\rightarrow$ nhánh `"layer_2_audit"` (kèm kiểm tra phạm vi trích xuất tại `"ioc_scoring_policy"`).
* **Quy ước tách biệt vùng chấm điểm (Metric Scope Isolation):**
  * **Tập chấm điểm TTP (`ttp_scoring_source = "section_4_mitre_table"`):** Chỉ đọc cột `Technique ID` của **Mục 4 (`MITRE ATT&CK Summary` table)**, cách ly hoàn toàn khỏi phần văn xuôi, ghi chú `Evidence Gaps` và các mã bị đánh giá `Reject/Weak`.
  * **Tập chấm điểm IOC (`source = "report_appendix"`, `appendix_detected = true`):** Chỉ đọc 3 dòng `proc:`, `file:`, `net:` của **Mục 8 (`Appendix: Benchmark Expected Artifacts Summary`)**, trong khi **Mục 7 (`Indicators of Compromise` table)** giữ trọn kho IOC & mã băm vận hành SOC.
* **Ánh xạ trường JSON sang cột bảng:**
  * $P_{\text{TTP}}$: `layer_2_audit.precision_ttps`
  * $R_{\text{TTP}}$: `layer_2_audit.recall_ttps`
  * $F1_{\text{TTP}}$: `layer_2_audit.f1_ttps`
  * $J_{\text{TTP}}$: `layer_2_audit.jaccard_ttps`
  * $P_{\text{IOC}}$: `layer_2_audit.precision_iocs`
  * $R_{\text{IOC}}$: `layer_2_audit.recall_iocs`
  * $F1_{\text{IOC}}$: `layer_2_audit.f1_iocs`
  * $S_{L2}$ *(Thang 10)*: `layer_2_audit.enrichment_quality_score`

**Mẫu trình bày Bảng RQ1 (Báo cáo Giảng viên):**

| Cấu hình Pipeline | $P_{\text{TTP}} \uparrow$ | $R_{\text{TTP}} \uparrow$ | $F1_{\text{TTP}} \uparrow$ | $J_{\text{TTP}} \uparrow$ | $P_{\text{IOC}} \uparrow$ | $R_{\text{IOC}} \uparrow$ | $F1_{\text{IOC}} \uparrow$ | $S_{L2} \text{ (/10)} \uparrow$ |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `B0_masoc` | ... | ... | ... | ... | ... | ... | ... | ... |
| `B1_structured_capsule` | ... | ... | ... | ... | ... | ... | ... | ... |
| `L1_gate` | ... | ... | ... | ... | ... | ... | ... | ... |
| `L2_semantic` | ... | ... | ... | ... | ... | ... | ... | ... |
| **`Full_ep_harness`** | **...** | **...** | **...** | **...** | **...** | **...** | **...** | **...** |

---

### 2.2. Bảng 2 — Kết quả Thực nghiệm RQ2 (Bảo toàn Bằng chứng & Chống Trôi dạt qua Handoff)
* **Nguồn dữ liệu:** File `ech_measurement.json` và `reasoning_eval_report.json`.
* **Ánh xạ trường JSON sang cột bảng:**
  * $\text{UCR}_{\text{find}}$ *(Hunter ban đầu)*: `ech_measurement.json` $\to$ `findings.unsupported_claim_rate`
  * $\text{UCR}_{\text{fwd}}$ *(Sau cổng Verifier)*: `ech_measurement.json` $\to$ `forwarded_findings.unsupported_claim_rate`
  * $\text{UCR}_{\text{ana}}$ *(Chặng Analyst)*: `ech_measurement.json` $\to$ `analysis.unsupported_claim_rate`
  * $\text{UCR}_{\text{rep}}$ *(Báo cáo cuối)*: `ech_measurement.json` $\to$ `report.unsupported_claim_rate`
  * $\text{ERV}_{\text{find}}$ *(Độ hợp lệ tham chiếu)*: `ech_measurement.json` $\to$ `findings.reference_validity`
  * $\text{PC}_{\text{rep}}$ *(Độ đầy đủ nguồn gốc)*: `ech_measurement.json` $\to$ `report.provenance_completeness`
  * $\text{ICR}_{\text{find}}$ *(Trích dẫn nhiễu)*: `ech_measurement.json` $\to$ `findings.irrelevant_citation_rate`
  * $F_{\text{TTP}}$ *(Bảo toàn TTP Promoted Analyst $\to$ Mục 4 Report)*: `reasoning_eval_report.json` $\to$ `stages.final_report.rule_based.ttp_fidelity_to_analyst`
  * $\text{ORS}$ *(Điểm lập luận /10 — sử dụng `seed_accountability_rate` cho chặng Analyst & đối chiếu trên tập `Verified` handoff)*: `reasoning_eval_report.json` $\to$ `overall_reasoning_score`

**Mẫu trình bày Bảng RQ2 (Báo cáo Giảng viên):**

| Cấu hình Pipeline | $\text{UCR}_{\text{find}} \downarrow$ | $\text{UCR}_{\text{fwd}} \downarrow$ | $\text{UCR}_{\text{ana}} \downarrow$ | $\text{UCR}_{\text{rep}} \downarrow$ | $\text{ERV}_{\text{find}} \uparrow$ | $\text{PC}_{\text{rep}} \uparrow$ | $\text{ICR}_{\text{find}} \downarrow$ | $F_{\text{TTP}} \uparrow$ | $\text{ORS (/10)} \uparrow$ |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `B0_masoc` | ... | ... | ... | ... | ... | ... | ... | ... | ... |
| `B1_structured_capsule` | ... | ... | ... | ... | ... | ... | ... | ... | ... |
| `L1_gate` | ... | ... | ... | ... | ... | ... | ... | ... | ... |
| `L2_semantic` | ... | ... | ... | ... | ... | ... | ... | ... | ... |
| **`Full_ep_harness`** | **...** | **...** | **...** | **...** | **...** | **...** | **...** | **...** | **...** |

> **Điểm nhấn phân tích khi giải thích Bảng RQ2 cho thầy:** So sánh độ sụt giảm từ cột $\text{UCR}_{\text{find}}$ sang cột $\text{UCR}_{\text{fwd}}$ và $\text{UCR}_{\text{rep}}$. Ở `B0` và `B1` (`shadow`), $\text{UCR}_{\text{fwd}} = \text{UCR}_{\text{find}}$ vì không có cơ chế chặn nội tuyến; từ `L1_gate` $\to$ `L2_semantic` $\to$ `Full_ep_harness`, các nhận định thiếu căn cứ bị lọc/sửa ngay tại Handoff trước khi tới *Analyst* và *Reporter*!

---

### 2.3. Bảng 3 — Kết quả Thực nghiệm RQ3 (Hiệu quả Điều phối Thích ứng, Trung thực Suy luận Liên Tác tử & Độ Ổn định Xuyên Kịch bản)
* **Nguồn dữ liệu:** Tổ hợp từ `ech_inline_audit.json`, `reasoning_eval_report.json` và `eval_report.json` *(loại bỏ hoàn toàn Độ trễ thời gian thực `Net Latency` vốn phụ thuộc nhiễu mạng và tải hàng đợi của máy chủ API đám mây)*.
* **Ánh xạ trường JSON & Công thức từng Metric:**
  * $\text{CGAR}$ *(Capsule Gate Acceptance Rate $\uparrow$)*: `ech_inline_audit.json` $\to$ `summary.gate.status_rates.ACCEPTED` — tỷ lệ các viên nang bàn giao (capsules) đạt chuẩn hợp đồng bằng chứng.
  * $\text{VTSR}$ *(Verified Task Survival Rate $\uparrow$)*: `reasoning_eval_report.json` $\to$ `stages.hunt_results.rule_based.verified_task_ratio` — tỷ lệ tác vụ điều tra sống sót hợp lệ qua cổng kiểm định (đo khả năng sửa lỗi cục bộ chống "chặn cứng quá tay" của `Adaptive Policy`).
  * $\text{IRFI}$ *(Inter-Agent Reasoning Faithfulness Index $\uparrow$, thang $[0, 1]$)*: Trung bình cộng của 3 chỉ số trung thực suy luận liên chặng trong `reasoning_eval_report.json`:
    $$\text{IRFI} = \frac{1}{3} \Big( \text{SAR} + \text{GEP} + F_{\text{TTP}} \cdot (1 - \text{UTA}) \Big)$$
    với $\text{SAR}$ = `seed_accountability_rate` (*Hunter $\to$ Analyst*), $\text{GEP}$ = `graph_expansion_precision` (*MITRE Graph Grounding*), và $F_{\text{TTP}} \cdot (1 - \text{UTA})$ = `ttp_fidelity_to_analyst * (1 - unsupported_ttp_addition_ratio)` (*Analyst $\to$ Reporter*).
  * $N_{\text{calls}}$ & $N_{\text{tokens}}$ *(Ngân sách suy luận bất biến theo mạng $\downarrow$)*: `metadata.openai_metrics.llm_calls` và `(input_tokens + output_tokens) / 1e6`.
  * $\eta_{\text{reason}}$ & $\eta_{\text{L2}}$ *(Hiệu suất Suy luận & Phát hiện trên mỗi triệu Token $\uparrow$)*:
    $$\eta_{\text{reason}} = \frac{\text{ORS}}{N_{\text{tokens}}}, \qquad \eta_{\text{L2}} = \frac{S_{L2}}{N_{\text{tokens}}}$$
  * **Khi chạy đủ $K = 5$ kịch bản (`S20, S23, S11, S16, S07`):** Bổ sung các cột **Cross-Scenario Stability**:
    * $\mu_{\text{ORS}} \pm \sigma_{\text{cross}}$ và $\mu_{S_{L2}} \pm \sigma_{\text{cross}}$: Trung bình & độ lệch chuẩn xuyên 5 kịch bản của điểm lập luận và điểm phát hiện.
    * $\text{ConsistencyRate}$ *(vs. `B1`)*: Tỷ lệ số kịch bản (trên 5 kịch bản) mà cấu hình duy trì cải thiện về $S_{L2}$ hoặc giảm $\text{UCR}_{\text{rep}}$ so với `B1_structured_capsule`.

**Mẫu trình bày Bảng RQ3:**

| Cấu hình Pipeline | $\text{CGAR} \uparrow$ | $\text{VTSR} \uparrow$ | $\text{IRFI} \uparrow$ | $N_{\text{calls}} \downarrow$ | $N_{\text{tokens}} \text{ (M)} \downarrow$ | $\eta_{\text{reason}} \uparrow$ | $\eta_{\text{L2}} \uparrow$ | $\mu_{\text{ORS}} \pm \sigma_{\text{cross}}$ *(Đủ 5 KB)* |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `B0_masoc` | — | ... | ... | ... | ... | ... | ... | ... |
| `B1_structured_capsule` | ... | ... | ... | ... | ... | ... | ... | ... |
| `L1_gate` | ... | ... | ... | ... | ... | ... | ... | ... |
| `L2_semantic` | ... | ... | ... | ... | ... | ... | ... | ... |
| **`Full_ep_harness`** | **...** | **...** | **...** | **...** | **...** | **...** | **...** | **...** |

---

## 3. Script Tự động Trích xuất Đủ 3 Bảng RQ1 – RQ2 – RQ3 ra Markdown (`summarize_rq_tables.py`)

Script độc lập [summarize_rq_tables.py](file:///d:/Nam4/KLTN/Project/EP-HARNESS-Evidence-preserving-agent-harness-framework-for-MA-SOC-in-APT/summarize_rq_tables.py) đã được đặt sẵn ngay tại thư mục gốc dự án (và tự động gọi ở cuối `run_pilot_5configs_deepseek.ps1`). Bạn có thể chạy lại bất cứ lúc nào bằng 1 dòng lệnh:

```powershell
# Gom bảng cho bản chạy Pilot 1 kịch bản (mặc định xuất ra experiments/pilot5_S23/rq_tables.md)
python summarize_rq_tables.py --name pilot5_S23

# Hoặc khi chạy xong trọn bộ 25 runs (tự động tính thêm μ ± σ_cross, ΔF1_TTP và ConsistencyRate xuyên kịch bản ở Bảng RQ3)
python summarize_rq_tables.py --name main25_deepseek --out rq_25runs_summary.md
```
