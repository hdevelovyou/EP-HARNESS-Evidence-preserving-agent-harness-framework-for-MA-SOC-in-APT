# ==============================================================================
# Script: monitor_rq4_resources.ps1
# Muc dich: Ghi mau dinh ky CPU, RAM (WorkingSet & Private MB), so luong workflow
#           EP-HARNESS dang chay song song va dung luong ech_ledger.jsonl de lay
#           so lieu thuc te phuc vu RQ4 (Live Multi-Workflow Resource Confirmation).
#
# Cach dung:
#   Mo Terminal 3 chay TRUOC khi bam S16 va S07:
#     .\monitor_rq4_resources.ps1
#   Script tu dong theo doi va tu chot file JSON tom tat p50/p95/Peak sau khi ca
#   hai kich ban chay xong (hoac bam Ctrl+C bat ky luc nao cung tu luu Summary!).
# ==============================================================================

param(
    [ValidateRange(1, 120)]
    [int]$IntervalSeconds = 5,

    [string]$OutCsv = "experiments\rq4_live_concurrency_samples.csv",

    [string]$OutSummaryJson = "experiments\rq4_live_concurrency_summary.json",

    [int]$AutoStopAfterIdleSeconds = 180,

    [int]$MaxSamples = 0
)

$ErrorActionPreference = "Continue"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

$repoRoot = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).Path }
Set-Location $repoRoot

$csvPath = Join-Path $repoRoot $OutCsv
$summaryPath = Join-Path $repoRoot $OutSummaryJson
New-Item -ItemType Directory -Path (Split-Path $csvPath -Parent) -Force | Out-Null

if (-not (Test-Path $csvPath)) {
    "timestamp,elapsed_s,active_workflows,active_launchers,active_scenarios,workflow_ram_rss_mb,workflow_ram_private_mb,workflow_cpu_pct,system_cpu_pct,total_ledger_files,total_ledger_kb" |
        Set-Content -Path $csvPath -Encoding UTF8
}

$logicalCores = [Environment]::ProcessorCount
if ($logicalCores -lt 1) { $logicalCores = 1 }

function Get-Percentile {
    param([double[]]$Values, [double]$Percentile)
    if (-not $Values -or $Values.Count -eq 0) { return 0.0 }
    $sorted = $Values | Sort-Object
    $idx = [int][math]::Ceiling(($Percentile / 100.0) * $sorted.Count) - 1
    if ($idx -lt 0) { $idx = 0 }
    if ($idx -ge $sorted.Count) { $idx = $sorted.Count - 1 }
    return [math]::Round([double]$sorted[$idx], 2)
}

$startTime = Get-Date
$prevCpuByPid = @{}
$prevSampleTime = $startTime
$seenAnyWorkflow = $false
$idleSince = $null
$sampleCount = 0

$rssHistory = New-Object System.Collections.Generic.List[double]
$privHistory = New-Object System.Collections.Generic.List[double]
$wfCpuHistory = New-Object System.Collections.Generic.List[double]
$concurrencyHistory = New-Object System.Collections.Generic.List[int]
$dualOverlapSeconds = 0.0

Write-Host "======================================================================" -ForegroundColor Cyan
Write-Host "[RQ4 MONITOR] Dang theo doi CPU/RAM cua cac workflow EP-HARNESS (moi ${IntervalSeconds}s)" -ForegroundColor Cyan
Write-Host "[CSV]     $csvPath" -ForegroundColor Cyan
Write-Host "[SUMMARY] $summaryPath" -ForegroundColor Cyan
Write-Host "Bam Ctrl+C bat ky luc nao (hoac doi S16 & S07 chay xong 3 phut) de xuat Summary." -ForegroundColor Yellow
Write-Host "======================================================================" -ForegroundColor Cyan

try {
    while ($true) {
        Start-Sleep -Seconds $IntervalSeconds
        $now = Get-Date
        $dt = ($now - $prevSampleTime).TotalSeconds
        if ($dt -le 0) { $dt = $IntervalSeconds }
        $elapsed = [math]::Round(($now - $startTime).TotalSeconds, 1)

        # Lay danh sach tien trinh python.exe kem CommandLine
        $cimProcs = @(Get-CimInstance Win32_Process -Filter "Name = 'python.exe'" -ErrorAction SilentlyContinue)
        $workflowPids = @()
        $launcherPids = @()
        $scenariosActive = New-Object System.Collections.Generic.List[string]

        foreach ($cp in $cimProcs) {
            $cmd = [string]$cp.CommandLine
            if ($cmd -match "(?i)(?:^|[\s\\/""])main\.py(?:\s|$|"")") {
                $workflowPids += [int]$cp.ProcessId
                if ($cmd -match "--scenario\s+([A-Za-z0-9_]+)") {
                    $sc = $Matches[1].ToUpper()
                    if (-not $scenariosActive.Contains($sc)) { $scenariosActive.Add($sc) }
                }
            }
            elseif ($cmd -match "(?i)ep_harness\.experiments\s+run") {
                $launcherPids += [int]$cp.ProcessId
            }
        }

        $allTargetPids = @($workflowPids + $launcherPids | Select-Object -Unique)
        $rssBytes = 0L
        $privBytes = 0L
        $cpuDeltaSec = 0.0
        $currCpuByPid = @{}

        foreach ($pidVal in $allTargetPids) {
            $gp = Get-Process -Id $pidVal -ErrorAction SilentlyContinue
            if ($null -ne $gp) {
                $rssBytes += [int64]$gp.WorkingSet64
                $privBytes += [int64]$gp.PrivateMemorySize64
                $totCpu = [double]$gp.TotalProcessorTime.TotalSeconds
                $currCpuByPid[$pidVal] = $totCpu
                if ($prevCpuByPid.ContainsKey($pidVal)) {
                    $diff = $totCpu - $prevCpuByPid[$pidVal]
                    if ($diff -gt 0) { $cpuDeltaSec += $diff }
                }
            }
        }
        $prevCpuByPid = $currCpuByPid
        $prevSampleTime = $now

        $rssMb = [math]::Round($rssBytes / 1MB, 2)
        $privMb = [math]::Round($privBytes / 1MB, 2)
        $wfCpuPct = [math]::Round(($cpuDeltaSec / ($dt * $logicalCores)) * 100.0, 2)

        $sysCpuObj = Get-CimInstance Win32_Processor -ErrorAction SilentlyContinue | Measure-Object -Property LoadPercentage -Average
        $sysCpuPct = if ($null -ne $sysCpuObj -and $null -ne $sysCpuObj.Average) { [math]::Round([double]$sysCpuObj.Average, 1) } else { 0.0 }

        # Kiem tra dung luong ech_ledger.jsonl hien co trong runs/
        $runsDir = Join-Path $repoRoot "runs"
        $ledgerFiles = if (Test-Path $runsDir) { @(Get-ChildItem -Path $runsDir -Filter "ech_ledger.jsonl" -Recurse -File -ErrorAction SilentlyContinue) } else { @() }
        $ledgerCount = $ledgerFiles.Count
        $ledgerBytes = ($ledgerFiles | Measure-Object -Property Length -Sum).Sum
        $ledgerKb = if ($ledgerBytes) { [math]::Round($ledgerBytes / 1KB, 1) } else { 0.0 }

        $wfCount = $workflowPids.Count
        $launcherCount = $launcherPids.Count
        $scLabel = if ($scenariosActive.Count -gt 0) { ($scenariosActive | Sort-Object) -join "+" } else { "IDLE" }

        $line = "{0},{1},{2},{3},{4},{5},{6},{7},{8},{9},{10}" -f `
            $now.ToString("yyyy-MM-dd HH:mm:ss"), $elapsed, $wfCount, $launcherCount, $scLabel, `
            $rssMb, $privMb, $wfCpuPct, $sysCpuPct, $ledgerCount, $ledgerKb
        Add-Content -Path $csvPath -Value $line -Encoding UTF8

        $sampleCount++
        if ($wfCount -gt 0) {
            $seenAnyWorkflow = $true
            $idleSince = $null
            $rssHistory.Add($rssMb)
            $privHistory.Add($privMb)
            $wfCpuHistory.Add($wfCpuPct)
            $concurrencyHistory.Add($wfCount)
            if ($wfCount -ge 2) {
                $dualOverlapSeconds += $dt
            }
        }
        elseif ($seenAnyWorkflow -and $launcherCount -eq 0) {
            if ($null -eq $idleSince) { $idleSince = $now }
            $idleElapsed = ($now - $idleSince).TotalSeconds
            if ($AutoStopAfterIdleSeconds -gt 0 -and $idleElapsed -ge $AutoStopAfterIdleSeconds) {
                Write-Host "`n[AUTO-STOP] Ca hai workflow da ket thuc (0 tien trinh trong $([math]::Round($idleElapsed))s)." -ForegroundColor Green
                break
            }
        }

        Write-Host ("[{0}] workflows={1} ({2}) | RAM_RSS={3} MB (Priv={4} MB) | WF_CPU={5}% (Sys={6}%) | ledgers={7} ({8} KB)" -f `
            $now.ToString("HH:mm:ss"), $wfCount, $scLabel, $rssMb, $privMb, $wfCpuPct, $sysCpuPct, $ledgerCount, $ledgerKb)

        if ($MaxSamples -gt 0 -and $sampleCount -ge $MaxSamples) {
            break
        }
    }
}
finally {
    $activeSamples = $rssHistory.Count
    $maxConc = if ($concurrencyHistory.Count -gt 0) { ($concurrencyHistory | Measure-Object -Maximum).Maximum } else { 0 }
    $peakRss = if ($activeSamples -gt 0) { [math]::Round(($rssHistory | Measure-Object -Maximum).Maximum, 2) } else { 0.0 }
    $peakPriv = if ($activeSamples -gt 0) { [math]::Round(($privHistory | Measure-Object -Maximum).Maximum, 2) } else { 0.0 }

    $summary = [ordered]@{
        generated_at                = (Get-Date).ToString("o")
        logical_cpu_cores           = $logicalCores
        interval_seconds            = $IntervalSeconds
        total_samples_recorded      = $sampleCount
        active_workflow_samples     = $activeSamples
        max_concurrent_workflows    = $maxConc
        dual_workflow_overlap_sec   = [math]::Round($dualOverlapSeconds, 1)
        workflow_ram_rss_mb         = [ordered]@{
            p50  = Get-Percentile -Values $rssHistory.ToArray() -Percentile 50
            p95  = Get-Percentile -Values $rssHistory.ToArray() -Percentile 95
            peak = $peakRss
        }
        workflow_ram_private_mb     = [ordered]@{
            p50  = Get-Percentile -Values $privHistory.ToArray() -Percentile 50
            p95  = Get-Percentile -Values $privHistory.ToArray() -Percentile 95
            peak = $peakPriv
        }
        workflow_cpu_pct            = [ordered]@{
            p50  = Get-Percentile -Values $wfCpuHistory.ToArray() -Percentile 50
            p95  = Get-Percentile -Values $wfCpuHistory.ToArray() -Percentile 95
            peak = if ($activeSamples -gt 0) { [math]::Round(($wfCpuHistory | Measure-Object -Maximum).Maximum, 2) } else { 0.0 }
        }
        csv_path                    = $csvPath
    }

    $summary | ConvertTo-Json -Depth 5 | Set-Content -Path $summaryPath -Encoding UTF8
    Write-Host "`n================ RQ4 LIVE RESOURCE SUMMARY ================" -ForegroundColor Cyan
    Write-Host ($summary | ConvertTo-Json -Depth 5)
    Write-Host "===========================================================" -ForegroundColor Cyan
}
