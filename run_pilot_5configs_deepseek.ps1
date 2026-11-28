# ==============================================================================
# Script: run_pilot_5configs_deepseek.ps1
# Mục đích: Chạy thử nghiệm Pilot 1 kịch bản qua đủ 5 cấu hình bậc thang
#           (B0_masoc -> B1_structured_capsule -> L1_gate -> L2_semantic -> Full_ep_harness)
#           trên mô hình đồng nhất DeepSeek V4 Flash để tổng hợp bảng báo cáo GVHD
# ==============================================================================

$ErrorActionPreference = "Stop"

# 0. CẤU HÌNH KỊCH BẢN PILOT & MODEL ĐỒNG NHẤT (Sửa tại đây nếu cần)
$SCENARIO   = "S23"                   # Chọn 1 trong 5 kịch bản: "S20", "S23", "S11", "S16", "S07"
$PROVIDER   = "deepseek"
$MODEL_ID   = "deepseek-v4-flash"     # Kiểm tra tên model chính xác qua model_deepseek_check.py nếu cần
$MAX_TOKENS = "32768"                 # DeepSeek V4 Flash mặc định 8K (bị cắt cụt ở ~21-24K chars), mở lên 32K (tối đa hỗ trợ 384K)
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

# 3. Kiểm tra môi trường DLL/embedding và snapshot LLM trước khi chạy (không tốn API call)
Write-Host "`n[CHECK] Kiểm tra nạp thư viện gốc (tránh lỗi Windows Application Control chặn scipy/chromadb) & cấu hình LLM:" -ForegroundColor Yellow
python -c "import scipy.spatial, sentence_transformers, chromadb; import json; from agents.llm_config import get_llm_config_snapshot; print(json.dumps(get_llm_config_snapshot(['coordinator','hunter','verifier','analyst','reporter','tools']), indent=2))"

# 4. Xem trước kế hoạch 5 runs (Dry-run)
Write-Host "`n[PLAN] Lập kế hoạch 5 runs cho kịch bản $SCENARIO..." -ForegroundColor Yellow
python -m ep_harness.experiments plan `
    --name $EXP_NAME `
    --configs $CONFIGS `
    --scenarios $SCENARIO `
    --repeats 1

# 5. Thực thi tuần tự 5 cấu hình (hỗ trợ tự động resume nếu hết quota)
Write-Host "`n[RUN] Bắt đầu thực thi 5 cấu hình trên kịch bản $SCENARIO..." -ForegroundColor Green
python -m ep_harness.experiments run `
    --name $EXP_NAME `
    --configs $CONFIGS `
    --scenarios $SCENARIO `
    --repeats 1 `
    --execute

# 6. Xuất bảng tóm tắt nhanh & gom trọn bộ 3 bảng RQ1, RQ2, RQ3 ra experiments/$EXP_NAME/rq_tables.md
Write-Host "`n[SUMMARY] Tổng hợp kết quả & xuất bảng RQ1-RQ2-RQ3:" -ForegroundColor Cyan
python -m ep_harness.experiments summarize --name $EXP_NAME
python summarize_rq_tables.py --name $EXP_NAME
