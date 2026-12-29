# ==============================================================================
# Script: run_pilot_5configs_deepseek.ps1
# Mục đích: Chạy thực nghiệm chuẩn hóa 1 kịch bản qua đủ 5 cấu hình bậc thang
#           (B0_masoc -> B1_structured_capsule -> L1_gate -> L2_semantic -> Full_ep_harness)
#           trên mô hình đồng nhất DeepSeek Flash (1M context) và xuất bảng RQ1-RQ2-RQ3.
# Cách dùng: Chỉ cần đổi đúng biến $SCENARIO ở mục 0 bên dưới rồi chạy script.
# ==============================================================================

$ErrorActionPreference = "Stop"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$env:PYTHONIOENCODING = "utf-8"

# 0. CHỈ SỬA TÊN KỊCH BẢN TẠI ĐÂY KHI CHẠY ("S23", "S11", "S20", "S16", "S07")
$SCENARIO    = "S16"
$FORCE_RERUN = $false                 # Đặt $true nếu muốn chạy đè lại từ đầu kịch bản đã có sẵn trong thư mục runs/
$ONLY_FULL   = $false               # Đặt $true nếu chỉ muốn chạy riêng Full_ep_harness để test nhanh rồi gộp bảng với 4 cấu hình cũ

# Cấu hình mô hình & ngân sách chuẩn hóa cố định xuyên suốt 5 kịch bản
$PROVIDER   = "deepseek"
$MODEL_ID   = "deepseek-v4-flash"     # Alias tương thích chính thức của deepseek-flash (1M context, 384K max output)
$MAX_TOKENS = "32768"                 # Trần output mỗi lượt gọi (đủ rộng cho cả báo cáo + khối evidence_claims)
$TASK_LIMIT = "350"                   # Bao phủ 100% sự kiện của cả 5 kịch bản (tối đa S07 = 342 events) với JSON nén
$TIMEOUT_S  = "600"                   # Timeout an toàn cho các kịch bản lớn S07, S16 (~140K input tokens)
$EXP_NAME   = "pilot5_${SCENARIO}"

$ALL_CONFIGS = @(
    "B0_masoc",
    "B1_structured_capsule",
    "L1_gate",
    "L2_semantic",
    "Full_ep_harness"
)
$CONFIGS = if ($ONLY_FULL) { @("Full_ep_harness") } else { $ALL_CONFIGS }

# Dọn sạch các biến định tuyến kịch bản cũ có thể tồn đọng từ phiên PowerShell trước
foreach ($staleVar in @("ARTIFACT_PATH", "SCENARIO_NAME", "GROUND_TRUTH_PATH", "SCENARIO_MANIFEST_PATH", "DOMAIN_PACK_PATH")) {
    Remove-Item -Path "Env:${staleVar}" -ErrorAction SilentlyContinue
}
$SCENARIO = $SCENARIO.Trim().ToUpper()
$env:SCENARIO_ID = $SCENARIO

$repoRoot = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).Path }
$telemetryPath = Join-Path $repoRoot "extracted_scenarios\${SCENARIO}_telemetry.json"
if (-not (Test-Path $telemetryPath)) {
    throw "Không tìm thấy file kịch bản: $telemetryPath. Chỉ chọn 1 trong: S23, S11, S20, S16, S07."
}

Write-Host "======================================================================" -ForegroundColor Cyan
Write-Host "[PILOT] Scenario: $SCENARIO | 5 Configs | Model: $PROVIDER / $MODEL_ID (max_tokens=$MAX_TOKENS, task_limit=$TASK_LIMIT)" -ForegroundColor Cyan
Write-Host "======================================================================" -ForegroundColor Cyan

# 1. Khóa đồng nhất LLM, max_tokens & timeout cho toàn bộ các vai trò Agent (ghi đè mọi thiết lập trong .env)
$env:AGENT_LLM_PROVIDER = $PROVIDER
$env:AGENT_MODEL = $MODEL_ID
$env:AGENT_MAX_TOKENS = $MAX_TOKENS
$env:AGENT_MODEL_TIMEOUT_SECONDS = $TIMEOUT_S
$env:DEEPSEEK_THINKING_MODE = "disabled"
$env:TASK_EVENT_LIMIT = $TASK_LIMIT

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

# 3. Kiểm tra pre-flight (API key, file kịch bản, NumPy Vector Retriever & snapshot LLM — không tốn API call)
Write-Host "`n[CHECK] Kiểm tra pre-flight môi trường, kịch bản $SCENARIO, Vector DB & cấu hình LLM:" -ForegroundColor Yellow
python -c "import os, json, scipy.spatial, sentence_transformers; from src.retriever import Retriever; r = Retriever(); assert r.collection.count() > 10000, 'Vector index rỗng!'; from dotenv import load_dotenv; load_dotenv('.env'); assert os.getenv('DEEPSEEK_API_KEY'), 'Thiếu DEEPSEEK_API_KEY trong .env!'; from src.extractor import EvidenceExtractor; from src.scenario_loader import resolve_scenario_runtime, load_scenario_ground_truth; spec = resolve_scenario_runtime(scenario='$SCENARIO'); gt = load_scenario_ground_truth(scenario_key=spec.scenario_key, artifact_path=spec.artifact_path); ex = EvidenceExtractor(); from agents.llm_config import get_llm_config_snapshot; print(json.dumps({'scenario': spec.scenario_key, 'artifact': spec.artifact_path, 'gt_ttps': len(gt.get('T_expert', [])), 'vector_docs': r.collection.count(), 'task_event_limit': ex.default_event_limit, 'llm': get_llm_config_snapshot(['coordinator','hunter','verifier','analyst','reporter','tools'])}, indent=2, ensure_ascii=False))"
if ($LASTEXITCODE -ne 0) {
    throw "Pre-flight check thất bại với mã lỗi $LASTEXITCODE"
}

# 4. Xem trước kế hoạch 5 runs (Dry-run)
Write-Host "`n[PLAN] Lập kế hoạch 5 runs cho kịch bản $SCENARIO..." -ForegroundColor Yellow
python -m ep_harness.experiments plan `
    --name $EXP_NAME `
    --configs $CONFIGS `
    --scenarios $SCENARIO `
    --repeats 1

# 5. Thực thi tuần tự 5 cấu hình (tự động resume nếu dừng giữa chừng; bật $FORCE_RERUN = $true nếu muốn chạy đè)
Write-Host "`n[RUN] Bắt đầu thực thi 5 cấu hình trên kịch bản $SCENARIO..." -ForegroundColor Green
$runArgs = @(
    "-m", "ep_harness.experiments", "run",
    "--name", $EXP_NAME,
    "--configs"
) + $CONFIGS + @(
    "--scenarios", $SCENARIO,
    "--repeats", "1",
    "--execute"
)
if ($FORCE_RERUN) {
    $runArgs += "--no-resume"
}
python @runArgs
if ($LASTEXITCODE -ne 0) {
    throw "Thực thi pipeline thất bại với mã lỗi $LASTEXITCODE (dừng ngay để không gộp nhầm kết quả cũ)."
}

# 6. Xuất bảng tóm tắt nhanh & gom trọn bộ 3 bảng RQ1, RQ2, RQ3 ra experiments/$EXP_NAME/rq_tables.md
if ($ONLY_FULL) {
    # Khôi phục plan.json đủ 5 cấu hình (0 tốn API) để bảng tổng hợp vẫn gom đủ B0..L2 cũ + Full_ep_harness mới nhất
    python -m ep_harness.experiments plan --name $EXP_NAME --configs $ALL_CONFIGS --scenarios $SCENARIO --repeats 1 | Out-Null
}
Write-Host "`n[SUMMARY] Tổng hợp kết quả & xuất bảng RQ1-RQ2-RQ3:" -ForegroundColor Cyan
python -m ep_harness.experiments summarize --name $EXP_NAME
python summarize_rq_tables.py --name $EXP_NAME
