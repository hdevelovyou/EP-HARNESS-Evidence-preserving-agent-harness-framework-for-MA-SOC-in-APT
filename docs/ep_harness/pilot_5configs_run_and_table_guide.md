# Hướng dẫn Chạy Pilot 1 Kịch bản qua 5 Cấu hình & Lập Bảng Số liệu Báo cáo Giảng viên

Tài liệu này cung cấp:
1. **Script PowerShell chạy thử nghiệm 1 kịch bản qua trọn bộ 5 cấu hình** (`B0_masoc`, `B1_structured_capsule`, `L1_gate`, `L2_semantic`, `Full_ep_harness`) trên mô hình đồng nhất **DeepSeek V4 Flash**.
2. **Ánh xạ chính xác từng Metric của RQ1 – RQ2 – RQ3 vào đường dẫn JSON** trong thư mục kết quả `runs/<run_id>/`.
3. **Mẫu 3 Bảng Số liệu chuẩn** để gửi giảng viên hướng dẫn kèm **Script Python tự động gom bảng (1-click)**.

---

## 1. Script Chạy 1 Kịch bản qua 5 Cấu hình (`run_pilot_5configs_deepseek.ps1`)

Trước khi chạy toàn bộ ma trận 25 runs, bạn chạy thử **1 kịch bản đại diện** (mặc định là `S23` hoặc `S20` — hai kịch bản nhẹ ~207 KB) qua đủ 5 bậc thang cấu hình để có ngay bộ số liệu 5 dòng đối chứng gửi giảng viên duyệt.

> **Lưu ý kiểm tra tên định danh Model trên API DeepSeek:**
> Chạy nhanh `py -3.11 model_deepseek_check.py` để xem chuỗi `model_id` chính xác mà endpoint DeepSeek của bạn trả về cho bản V4 Flash (ví dụ `deepseek-v4-flash` hoặc `deepseek-chat`), sau đó gán vào biến `$MODEL_ID` ở dòng 11 bên dưới.

Bạn có thể lưu đoạn mã dưới đây thành file `run_pilot_5configs_deepseek.ps1` ở thư mục gốc dự án (đã được tạo sẵn tại [run_pilot_5configs_deepseek.ps1](file:///d:/Nam4/KLTN/Project/EP-HARNESS-Evidence-preserving-agent-harness-framework-for-MA-SOC-in-APT/run_pilot_5configs_deepseek.ps1)) và chạy bằng lệnh `.\run_pilot_5configs_deepseek.ps1`:

```powershell
$ErrorActionPreference = "Stop"

# ==============================================================================
# 0. CẤU HÌNH KỊCH BẢN PILOT & MODEL ĐỒNG NHẤT (Sửa tại đây nếu cần)
# ==============================================================================
$SCENARIO  = "S23"                   # Chọn 1 trong 5 kịch bản: "S20", "S23", "S11", "S16", "S07"
$PROVIDER  = "deepseek"
$MODEL_ID  = "deepseek-v4-flash"     # Đổi đúng model_id từ model_deepseek_check.py nếu khác tên
$EXP_NAME  = "pilot5_${SCENARIO}"

$CONFIGS = @(
    "B0_masoc",
    "B1_structured_capsule",
    "L1_gate",
    "L2_semantic",
    "Full_ep_harness"
)

Write-Host "======================================================================" -ForegroundColor Cyan
Write-Host "[PILOT] Scenario: $SCENARIO | 5 Configs | Model: $PROVIDER / $MODEL_ID" -ForegroundColor Cyan
Write-Host "======================================================================" -ForegroundColor Cyan

# 1. Khóa đồng nhất LLM cho toàn bộ các vai trò Agent (ghi đè mọi thiết lập trong .env)
$env:AGENT_LLM_PROVIDER = $PROVIDER
$env:AGENT_MODEL = $MODEL_ID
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
}

# 2. Cố định các công tắc tầng điều phối MA-SOC nền tảng
$env:COLLABORATION_STRATEGY = "hierarchical"
$env:PROMPT_TECHNIQUE = "role_based_zero_shot"
$env:ENABLE_DAG_ORCHESTRATOR = "true"
$env:ENABLE_IOC_CURATOR = "true"
$env:ENABLE_TTP_RELATIONS_GRAPH = "true"
$env:ENABLE_MITRE_MAPPER = "true"
$env:ENABLE_LLM_REASONING_JUDGE = "false"

# 3. Kiểm tra snapshot LLM trước khi chạy (không tốn API call)
Write-Host "`n[CHECK] Xác nhận cấu hình LLM đồng nhất:" -ForegroundColor Yellow
python -c "import json; from agents.llm_config import get_llm_config_snapshot; print(json.dumps(get_llm_config_snapshot(['coordinator','hunter','verifier','analyst','reporter','tools']), indent=2))"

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

# 6. Xuất bảng tóm tắt nhanh mặc định của bộ thí nghiệm
Write-Host "`n[SUMMARY] Tổng hợp sơ bộ:" -ForegroundColor Cyan
python -m ep_harness.experiments summarize --name $EXP_NAME
```

> **Mẹo Resume an toàn:** Nếu đang chạy tới cấu hình thứ 3 hoặc thứ 4 mà gặp giới hạn hạn mức ngày (mã thoát `75`), bạn chỉ cần chạy lại đúng lệnh `.\run_pilot_5configs_deepseek.ps1` (không có cờ `--no-resume`) — hệ thống sẽ tự động bỏ qua các cấu hình đã có `eval_report.json` và chạy tiếp cấu hình còn dở!

---

## 2. Hướng dẫn Đọc File JSON & Lập 3 Bảng Số liệu Tương ứng với RQ1, RQ2, RQ3

Sau khi chạy xong 5 cấu hình cho kịch bản (ví dụ `S23`), trong thư mục `runs/` sẽ có 5 thư mục con dạng `pilot5_S23_<Config>_S23_r1_<timestamp>/`. Trong mỗi thư mục con có **3 file JSON chứa toàn bộ số liệu** tương ứng với 3 Câu hỏi Nghiên cứu:

### 2.1. Bảng 1 — Kết quả Thực nghiệm RQ1 (Hiệu năng Tái dựng TTP & IOC)
* **Nguồn dữ liệu:** File `eval_report.json` $\rightarrow$ nhánh `"layer_2_audit"`.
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
  * $F_{\text{TTP}}$ *(Bảo toàn TTP Analyst $\to$ Report)*: `reasoning_eval_report.json` $\to$ `stages.final_report.rule_based.ttp_fidelity_to_analyst`
  * $\text{ORS}$ *(Điểm lập luận /10)*: `reasoning_eval_report.json` $\to$ `overall_reasoning_score`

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

### 2.3. Bảng 3 — Kết quả Thực nghiệm RQ3 (Chi phí Vận hành & Độ Ổn định Xuyên Kịch bản)
* **Nguồn dữ liệu:** File `eval_report.json` $\rightarrow$ nhánh `"metadata"`.
* **Ánh xạ trường JSON sang cột bảng (cho từng kịch bản hoặc trung bình 5 kịch bản):**
  * $N_{\text{calls}}$ *(Số lượt gọi LLM)*: `metadata.openai_metrics.llm_calls`
  * $N_{\text{tokens}}$ *(Triệu Tokens)*: `(metadata.openai_metrics.input_tokens + metadata.openai_metrics.output_tokens) / 1e6`
  * $L_{\text{net}}$ *(Thời gian chạy ròng, giây)*: `metadata.latency_seconds - metadata.openai_metrics.rate_limit.wait_seconds`
  * $\eta_{\text{token}}$ *(Điểm $S_{L2}$ / 1M Tokens)*: `layer_2_audit.enrichment_quality_score / (N_tokens)`
  * **Khi chạy đủ $K = 5$ kịch bản (`S20, S23, S11, S16, S07`):** Bổ sung thêm 3 cột **Cross-Scenario Stability** tính trên 5 kịch bản:
    * $\mu_{S_{L2}} \pm \sigma_{\text{cross}}$: Trung bình và độ lệch chuẩn xuyên 5 kịch bản của điểm $S_{L2}$.
    * $\overline{\Delta F1_{\text{TTP}}}$ *(vs. `B1`)*: Mức tăng $F1_{\text{TTP}}$ trung bình qua 5 kịch bản so với `B1_structured_capsule`.
    * $\text{ConsistencyRate}$: Tỷ lệ số kịch bản (trên 5 kịch bản, ví dụ `5/5 = 100%`) mà cấu hình đạt cải thiện đồng thời về $S_{L2}$ hoặc giảm $\text{UCR}_{\text{rep}}$ so với `B1`.

**Mẫu trình bày Bảng RQ3:**

| Cấu hình Pipeline | $N_{\text{calls}}$ | $N_{\text{tokens}} \text{ (M)}$ | $L_{\text{net}} \text{ (s)}$ | $\eta_{\text{token}} \uparrow$ | $\mu_{S_{L2}} \pm \sigma_{\text{cross}}$ *(Khi đủ 5 kịch bản)* | $\text{ConsistencyRate}$ *(vs. B1)* |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| `B0_masoc` | ... | ... | ... | ... | ... | — |
| `B1_structured_capsule` | ... | ... | ... | ... | ... | *(Baseline)* |
| `L1_gate` | ... | ... | ... | ... | ... | ... |
| `L2_semantic` | ... | ... | ... | ... | ... | ... |
| **`Full_ep_harness`** | **...** | **...** | **...** | **...** | **...** | **...** |

---

## 3. Lệnh Tự động Trích xuất Đủ 3 Bảng RQ1 – RQ2 – RQ3 ra Markdown

Sau khi chạy xong `.\run_pilot_5configs_deepseek.ps1` (ví dụ với `$EXP_NAME = "pilot5_S23"`), bạn chỉ cần chạy đoạn lệnh Python một dòng dưới đây để hệ thống tự động đọc toàn bộ 5 thư mục kết quả và in thẳng ra **3 bảng Markdown hoàn chỉnh cho RQ1, RQ2, RQ3** để copy gửi thầy:

```powershell
python -c "
import json, pathlib

exp_name = 'pilot5_S23'
plan = json.loads(pathlib.Path(f'experiments/{exp_name}/plan.json').read_text(encoding='utf-8'))
runs_root = pathlib.Path('runs')

rows = []
for r in plan['runs']:
    cands = sorted(f for f in runs_root.glob(r['run_name'] + '_*') if (f / 'eval_report.json').exists())
    if not cands: continue
    d = cands[-1]
    ev = json.loads((d / 'eval_report.json').read_text(encoding='utf-8'))
    ech = json.loads((d / 'ech_measurement.json').read_text(encoding='utf-8'))
    rea = json.loads((d / 'reasoning_eval_report.json').read_text(encoding='utf-8'))
    l2 = ev['layer_2_audit']
    om = ev['metadata']['openai_metrics']
    tok_m = (om.get('input_tokens', 0) + om.get('output_tokens', 0)) / 1e6
    lat_net = ev['metadata']['latency_seconds'] - (om.get('rate_limit') or {}).get('wait_seconds', 0.0)
    eta = (l2['enrichment_quality_score'] / tok_m) if tok_m > 0 else 0.0
    rows.append({
        'cfg': r['config'], 'sc': r['scenario'],
        'p_t': l2['precision_ttps'], 'r_t': l2['recall_ttps'], 'f1_t': l2['f1_ttps'], 'j_t': l2['jaccard_ttps'],
        'p_i': l2['precision_iocs'], 'r_i': l2['recall_iocs'], 'f1_i': l2['f1_iocs'], 'sl2': l2['enrichment_quality_score'],
        'ucr_f': ech['findings']['unsupported_claim_rate'], 'ucr_fw': ech['forwarded_findings']['unsupported_claim_rate'],
        'ucr_a': ech['analysis']['unsupported_claim_rate'], 'ucr_r': ech['report']['unsupported_claim_rate'],
        'erv': ech['findings']['reference_validity'], 'pc': ech['report']['provenance_completeness'],
        'icr': ech['findings']['irrelevant_citation_rate'],
        'fttp': rea['stages']['final_report']['rule_based']['ttp_fidelity_to_analyst'],
        'ors': rea['overall_reasoning_score'],
        'calls': om.get('llm_calls', 0), 'tok_m': round(tok_m, 3), 'lat': round(lat_net, 1), 'eta': round(eta, 3),
    })

print('\n### BẢNG RQ1: HIỆU NĂNG TÁI DỰNG TTP & IOC')
print('| Config | P_TTP | R_TTP | F1_TTP | J_TTP | P_IOC | R_IOC | F1_IOC | S_L2 (/10) |')
print('|---|---:|---:|---:|---:|---:|---:|---:|---:|')
for x in rows:
    print(f\"| {x['cfg']} | {x['p_t']} | {x['r_t']} | {x['f1_t']} | {x['j_t']} | {x['p_i']} | {x['r_i']} | {x['f1_i']} | {x['sl2']} |\")

print('\n### BẢNG RQ2: BẢO TOÀN BẰNG CHỨNG & ĐỘ TRUNG THỰC HANDOFF')
print('| Config | UCR_find | UCR_fwd | UCR_ana | UCR_rep | ERV_find | PC_rep | ICR_find | F_TTP | ORS (/10) |')
print('|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|')
for x in rows:
    print(f\"| {x['cfg']} | {x['ucr_f']} | {x['ucr_fw']} | {x['ucr_a']} | {x['ucr_r']} | {x['erv']} | {x['pc']} | {x['icr']} | {x['fttp']} | {x['ors']} |\")

print('\n### BẢNG RQ3: CHI PHÍ VẬN HÀNH & HIỆU SUẤT ĐIỀU PHỐI')
print('| Config | LLM Calls | Tokens (M) | Net Latency (s) | Efficiency (S_L2 / 1M Tok) |')
print('|---|---:|---:|---:|---:|')
for x in rows:
    print(f\"| {x['cfg']} | {x['calls']} | {x['tok_m']} | {x['lat']} | {x['eta']} |\")
"
```
