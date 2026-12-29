<#
.SYNOPSIS
    Stops PR Sentinel AI local services started by start.ps1 on Windows 11.

.DESCRIPTION
    Terminates the FastAPI backend and Next.js frontend process trees recorded
    in .runtime\pids.json and verifies ports 8000/3000 are released.
#>
[CmdletBinding()]
param()

$ErrorActionPreference = "Continue"

$ProjectRoot = $PSScriptRoot
$RuntimeDir = Join-Path $ProjectRoot ".runtime"
$PidFile = Join-Path $RuntimeDir "pids.json"

function Stop-ProcessTree {
    param(
        [int]$ProcessId,
        [string]$Label
    )
    if ($ProcessId -le 0) { return }
    $proc = Get-Process -Id $ProcessId -ErrorAction SilentlyContinue
    if ($null -eq $proc) {
        Write-Host "[INFO] $Label (PID $ProcessId) is not running." -ForegroundColor DarkGray
        return
    }

    Write-Host "[PR Sentinel] Stopping $Label (PID $ProcessId)..." -ForegroundColor Cyan
    if (Get-Command "taskkill.exe" -ErrorAction SilentlyContinue) {
        & taskkill.exe /PID $ProcessId /T /F | Out-Null
    } else {
        Stop-Process -Id $ProcessId -Force -ErrorAction SilentlyContinue
    }
    Start-Sleep -Milliseconds 300
    if ($null -eq (Get-Process -Id $ProcessId -ErrorAction SilentlyContinue)) {
        Write-Host "[OK] Stopped $Label." -ForegroundColor Green
    } else {
        Write-Host "[WARN] $Label (PID $ProcessId) may still be exiting." -ForegroundColor Yellow
    }
}

if (-not (Test-Path -LiteralPath $PidFile)) {
    Write-Host "[INFO] No .runtime\pids.json found. Checking ports 8000 and 3000..." -ForegroundColor Yellow
    foreach ($Port in @(8000, 3000)) {
        try {
            $conns = Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue
            foreach ($c in $conns) {
                Write-Host "[WARN] Port $Port is still held by PID $($c.OwningProcess). Stop it manually with: taskkill /PID $($c.OwningProcess) /T /F" -ForegroundColor Yellow
            }
        } catch {
            # Ignore if Get-NetTCPConnection is unavailable
        }
    }
    exit 0
}

$State = Get-Content -LiteralPath $PidFile -Raw | ConvertFrom-Json

if ($State.frontend_pid) {
    Stop-ProcessTree -ProcessId ([int]$State.frontend_pid) -Label "Next.js frontend"
}
if ($State.backend_pid) {
    Stop-ProcessTree -ProcessId ([int]$State.backend_pid) -Label "FastAPI backend"
}

Remove-Item -LiteralPath $PidFile -Force -ErrorAction SilentlyContinue
Write-Host "[OK] PR Sentinel AI local services stopped." -ForegroundColor Green
