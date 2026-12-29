# ==============================================================================
# Script: run_scenario_5configs.ps1
# Muc dich: Chay thuc nghiem chuan hoa cho 1 kich ban bat ky (ho tro chay song song
#           nhieu cua so PowerShell cho S16 & S07, hoac chay lap R=3 tren S23)
#           khong dung cham bat ky file nao trong ep_harness/ hay src/.
#
# Vi du su dung:
#   Terminal 1: .\run_scenario_5configs.ps1 -Scenario S16
#   Terminal 2: .\run_scenario_5configs.ps1 -Scenario S07   (bam sau Terminal 1 ~45-60s)
#   Chay Variance R=3 tren S23:
#     .\run_scenario_5configs.ps1 -Scenario S23 -Configs B0_masoc,L2_semantic,Full_ep_harness -Repeats 3 -ExpName var3_S23
# ==============================================================================

param(
    [Parameter(Mandatory = $true)]
    [ValidateSet("S23", "S11", "S20", "S16", "S07")]
    [string]$Scenario,

    [string[]]$Configs = @(
        "B0_masoc",
        "B1_structured_capsule",
        "L1_gate",
        "L2_semantic",
        "Full_ep_harness"
    ),

    [ValidateRange(1, 20)]
    [int]$Repeats = 1,

    [string]$ExpName = "",

    [int]$MaxRateLimitWaits = 12,

    [switch]$ForceRerun,

    [switch]$DryRun
)

$ErrorActionPreference = "Stop"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$env:PYTHONIOENCODING = "utf-8"
$env:PYTHONUNBUFFERED = "1"

# Ho tro truyen -Configs "B0_masoc,L2_semantic,Full_ep_harness" dang chuoi phay
$ResolvedConfigs = @()
foreach ($item in $Configs) {
    foreach ($part in ($item -split ",")) {
        $clean = $part.Trim()
        if ($clean) { $ResolvedConfigs += $clean }
    }
}
$ValidConfigs = @("B0_masoc", "B1_structured_capsule", "B1c_structured_capsule_cards", "L1_gate", "L2_semantic", "Full_ep_harness")
foreach ($c in $ResolvedConfigs) {
    if ($c -notin $ValidConfigs) {
        throw "Config khong hop le: '$c'. Chi chap nhan: $($ValidConfigs -join ', ')"
    }
}

$SCENARIO = $Scenario.Trim().ToUpper()
if (-not $ExpName) {
    $ExpName = "pilot5_${SCENARIO}"
}

# 0. Don sach bien moi truong cu trong phien PowerShell hien tai
foreach ($staleVar in @("ARTIFACT_PATH", "SCENARIO_NAME", "GROUND_TRUTH_PATH", "SCENARIO_MANIFEST_PATH", "DOMAIN_PACK_PATH")) {
    Remove-Item -Path "Env:${staleVar}" -ErrorAction SilentlyContinue
}
$env:SCENARIO_ID = $SCENARIO

$repoRoot = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).Path }
Set-Location $repoRoot

$telemetryPath = Join-Path $repoRoot "extracted_scenarios\${SCENARIO}_telemetry.json"
if (-not (Test-Path $telemetryPath)) {
    throw "Khong tim thay file kich ban: $telemetryPath"
}

$expDir = Join-Path $repoRoot "experiments\${ExpName}"
New-Item -ItemType Directory -Path $expDir -Force | Out-Null
$tsTag = (Get-Date).ToString("yyyyMMdd_HHmmss")
$logFile = Join-Path $expDir "console_${SCENARIO}_${tsTag}.log"

# 1. Khoa dong nhat LLM, max_tokens, timeout & rate-limit waits (y het pilot5 chuan)
$PROVIDER   = "deepseek"
$MODEL_ID   = "deepseek-v4-flash"
$MAX_TOKENS = "32768"
$TASK_LIMIT = "350"
$TIMEOUT_S  = "600"

$env:AGENT_LLM_PROVIDER = $PROVIDER
$env:AGENT_MODEL = $MODEL_ID
$env:AGENT_MAX_TOKENS = $MAX_TOKENS
$env:AGENT_MODEL_TIMEOUT_SECONDS = $TIMEOUT_S
$env:DEEPSEEK_THINKING_MODE = "disabled"
$env:TASK_EVENT_LIMIT = $TASK_LIMIT
$env:LLM_RATE_LIMIT_MAX_WAITS = [string]$MaxRateLimitWaits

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

# 2. Co dinh cac cong tac tang dieu phoi MA-SOC nen tang
$env:COLLABORATION_STRATEGY = "hierarchical"
$env:PROMPT_TECHNIQUE = "role_based_zero_shot"
$env:ENABLE_DAG_ORCHESTRATOR = "true"
$env:ENABLE_IOC_CURATOR = "true"
$env:ENABLE_TTP_RELATIONS_GRAPH = "true"
$env:ENABLE_MITRE_MAPPER = "true"
$env:ENABLE_LLM_REASONING_JUDGE = "false"

function Invoke-PythonLogged {
    param([string[]]$PyArgs)
    $prevEAP = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        & python @PyArgs 2>&1 | Tee-Object -FilePath $logFile -Append | Out-Host
        $exitCode = if ($null -ne $LASTEXITCODE) { [int]$LASTEXITCODE } else { 0 }
        return $exitCode
    }
    finally {
        $ErrorActionPreference = $prevEAP
    }
}

Write-Host "======================================================================" -ForegroundColor Cyan
Write-Host "[LAUNCH] Scenario: $SCENARIO | Exp: $ExpName | Repeats: $Repeats | RateLimitMaxWaits: $MaxRateLimitWaits" -ForegroundColor Cyan
Write-Host "[CONFIGS] $($ResolvedConfigs -join ' -> ')" -ForegroundColor Cyan
Write-Host "[LOG] $logFile" -ForegroundColor Cyan
Write-Host "======================================================================" -ForegroundColor Cyan

# 3. Pre-flight check (0 API call) + kiem tra harness fingerprint
Write-Host "`n[CHECK] Pre-flight kiem tra kich ban $SCENARIO, Vector DB, Label Guard & Harness Fingerprint..." -ForegroundColor Yellow
$preflightCode = @"
import os, json
from pathlib import Path
from dotenv import load_dotenv
load_dotenv('.env')
assert os.getenv('DEEPSEEK_API_KEY'), 'Thieu DEEPSEEK_API_KEY trong .env!'
from src.retriever import Retriever
r = Retriever()
assert r.collection.count() > 10000, 'Vector index rong!'
from src.extractor import EvidenceExtractor
from ep_harness.label_guard import mask_labels, assert_no_labels
from ep_harness.manifest import HarnessManifest
from src.scenario_loader import resolve_scenario_runtime, load_scenario_ground_truth
spec = resolve_scenario_runtime(scenario='$SCENARIO')
gt = load_scenario_ground_truth(scenario_key=spec.scenario_key, artifact_path=spec.artifact_path)
ex = EvidenceExtractor()
raw = Path(spec.artifact_path).read_text(encoding='utf-8')
masked = mask_labels(ex.sanitize_raw_log(raw), markers=True).text
assert_no_labels(masked, 'preflight_raw')
store = ex.extract(masked)
assert_no_labels(store, 'preflight_store')
fp = HarnessManifest.load('ep_harness/harness.json').fingerprint()
from agents.llm_config import get_llm_config_snapshot
print(json.dumps({
    'scenario': spec.scenario_key,
    'events': len(store.get('events', [])),
    'gt_ttps': len(gt.get('T_expert', [])),
    'vector_docs': r.collection.count(),
    'task_event_limit': ex.default_event_limit,
    'harness_sha256': fp['harness_sha256'][:16],
    'llm_model': get_llm_config_snapshot(['hunter'])['hunter']['model']
}, indent=2, ensure_ascii=False))
"@

$code = Invoke-PythonLogged -PyArgs @("-c", $preflightCode)
if ($code -ne 0) {
    throw "Pre-flight check that bai voi ma loi $code"
}

# 4. Lap ke hoach (Plan)
Write-Host "`n[PLAN] Lap ke hoach runs cho $ExpName..." -ForegroundColor Yellow
$planArgs = @("-m", "ep_harness.experiments", "plan", "--name", $ExpName, "--configs") + $ResolvedConfigs + @("--scenarios", $SCENARIO, "--repeats", [string]$Repeats)
$code = Invoke-PythonLogged -PyArgs $planArgs
if ($code -ne 0) {
    throw "Lap ke hoach that bai voi ma loi $code"
}

if ($DryRun) {
    Write-Host "`n[DRY-RUN] Hoan tat kiem tra Pre-flight & Plan (khong goi API LLM)." -ForegroundColor Green
    exit 0
}

# 5. Thuc thi va ghi moc thoi gian wall-clock phuc vu RQ4
$startWall = Get-Date
Write-Host "`n[RUN] Bat dau thuc thi luc $($startWall.ToString('yyyy-MM-dd HH:mm:ss'))..." -ForegroundColor Green

$runArgs = @("-m", "ep_harness.experiments", "run", "--name", $ExpName, "--configs") + $ResolvedConfigs + @("--scenarios", $SCENARIO, "--repeats", [string]$Repeats, "--execute")
if ($ForceRerun) {
    $runArgs += "--no-resume"
}

$runExit = Invoke-PythonLogged -PyArgs $runArgs
$endWall = Get-Date
$elapsedSec = [math]::Round(($endWall - $startWall).TotalSeconds, 2)

$wallMeta = @{
    experiment         = $ExpName
    scenario           = $SCENARIO
    configs            = $ResolvedConfigs
    repeats            = $Repeats
    started_at         = $startWall.ToString("o")
    finished_at        = $endWall.ToString("o")
    wall_clock_seconds = $elapsedSec
    exit_code          = $runExit
    log_file           = $logFile
}
$wallMetaPath = Join-Path $expDir "wallclock_${SCENARIO}_${tsTag}.json"
$wallMeta | ConvertTo-Json -Depth 4 | Set-Content -Path $wallMetaPath -Encoding UTF8

if ($runExit -ne 0) {
    throw "Thuc thi pipeline dung voi ma loi $runExit sau ${elapsedSec}s (xem chi tiet tai $logFile)."
}

# 6. Xuat bang RQ1-RQ2-RQ3
Write-Host "`n[SUMMARY] Tong hop ket qua & xuat bang RQ1-RQ2-RQ3 ($ExpName)..." -ForegroundColor Cyan
[void](Invoke-PythonLogged -PyArgs @("-m", "ep_harness.experiments", "summarize", "--name", $ExpName))
[void](Invoke-PythonLogged -PyArgs @("summarize_rq_tables.py", "--name", $ExpName))

Write-Host "`n[DONE] Hoan tat $ExpName trong ${elapsedSec}s! Bang ket qua tai: experiments\${ExpName}\rq_tables.md" -ForegroundColor Green
