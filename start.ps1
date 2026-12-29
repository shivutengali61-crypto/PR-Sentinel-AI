<#
.SYNOPSIS
    Starts PR Sentinel AI locally on Windows 11 (FastAPI backend + Next.js frontend).

.DESCRIPTION
    Windows PowerShell 5.1+ compatible startup script designed for D:\PR-Sentinel-AI.
    - Verifies Python and Node.js availability.
    - Creates .venv and installs backend/frontend dependencies if missing.
    - Bootstraps .env (with an auto-generated JWT_SECRET_KEY) and frontend\.env.local.
    - Runs Alembic database migrations.
    - Starts Uvicorn (FastAPI backend) on http://127.0.0.1:8000 and Next.js on http://127.0.0.1:3000.
    - Stores PIDs in .runtime\pids.json and logs in .runtime\*.log so .\stop.ps1 shuts down cleanly.

.PARAMETER SkipInstall
    Skip creating/installing Python and npm dependencies.
.PARAMETER NoFrontend
    Start only the FastAPI backend.
.PARAMETER NoReload
    Run Uvicorn without --reload.
.PARAMETER OpenBrowser
    Open the frontend dashboard URL in the default browser once healthy.
.PARAMETER BackendPort
    Backend port (default: 8000).
.PARAMETER FrontendPort
    Frontend port (default: 3000).
#>
[CmdletBinding()]
param(
    [switch]$SkipInstall,
    [switch]$NoFrontend,
    [switch]$NoReload,
    [switch]$OpenBrowser,
    [int]$BackendPort = 8000,
    [int]$FrontendPort = 3000
)

$ErrorActionPreference = "Stop"

$ProjectRoot = $PSScriptRoot
Set-Location -LiteralPath $ProjectRoot

$RuntimeDir = Join-Path $ProjectRoot ".runtime"
$PidFile = Join-Path $RuntimeDir "pids.json"
$BackendLog = Join-Path $RuntimeDir "backend.log"
$BackendErrLog = Join-Path $RuntimeDir "backend.err.log"
$FrontendLog = Join-Path $RuntimeDir "frontend.log"
$FrontendErrLog = Join-Path $RuntimeDir "frontend.err.log"

$BackendHost = "127.0.0.1"
$BackendUrl = "http://${BackendHost}:${BackendPort}"
$HealthUrl = "${BackendUrl}/api/health"
$DocsUrl = "${BackendUrl}/docs"
$FrontendUrl = "http://localhost:${FrontendPort}"

function Write-Step {
    param([string]$Message)
    Write-Host "[PR Sentinel] $Message" -ForegroundColor Cyan
}

function Write-Ok {
    param([string]$Message)
    Write-Host "[OK] $Message" -ForegroundColor Green
}

function Write-Warn {
    param([string]$Message)
    Write-Host "[WARN] $Message" -ForegroundColor Yellow
}

function Test-PortInUse {
    param([int]$Port)
    try {
        $conn = Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue
        return $null -ne $conn
    } catch {
        $listener = $null
        try {
            $listener = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, $Port)
            $listener.Start()
            return $false
        } catch {
            return $true
        } finally {
            if ($null -ne $listener) { $listener.Stop() }
        }
    }
}

function Wait-HttpOk {
    param(
        [string]$Url,
        [int]$TimeoutSeconds = 45
    )
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    while ((Get-Date) -lt $deadline) {
        try {
            $resp = Invoke-WebRequest -Uri $Url -UseBasicParsing -TimeoutSec 3 -ErrorAction Stop
            if ($resp.StatusCode -ge 200 -and $resp.StatusCode -lt 400) {
                return $true
            }
        } catch {
            Start-Sleep -Milliseconds 500
        }
    }
    return $false
}

function Get-SystemPython {
    if (Get-Command "py" -ErrorAction SilentlyContinue) {
        return @{ Exe = "py"; Args = @("-3") }
    }
    if (Get-Command "python" -ErrorAction SilentlyContinue) {
        return @{ Exe = "python"; Args = @() }
    }
    throw "Python 3.11+ was not found on PATH. Install Python from https://www.python.org/downloads/ and re-run start.ps1."
}

# 1. Ensure runtime directory exists
if (-not (Test-Path -LiteralPath $RuntimeDir)) {
    New-Item -ItemType Directory -Path $RuntimeDir | Out-Null
}

# 2. Abort if previous managed instances are still listening
if (Test-Path -LiteralPath $PidFile) {
    Write-Warn "Found existing .runtime\pids.json. Run .\stop.ps1 first if services are still running."
}
if (Test-PortInUse -Port $BackendPort) {
    throw "Port $BackendPort is already in use. Stop the existing process or run .\stop.ps1."
}
if ((-not $NoFrontend) -and (Test-PortInUse -Port $FrontendPort)) {
    throw "Port $FrontendPort is already in use. Stop the existing process or run .\stop.ps1."
}

# 3. Verify backend & frontend files exist
if (-not (Test-Path -LiteralPath (Join-Path $ProjectRoot "backend\main.py"))) {
    throw "Could not locate backend\main.py under $ProjectRoot."
}
$FrontendDir = Join-Path $ProjectRoot "frontend"
$HasFrontend = (Test-Path -LiteralPath (Join-Path $FrontendDir "package.json")) -and (-not $NoFrontend)

# 4. Prepare Python virtual environment
$VenvPython = Join-Path $ProjectRoot ".venv\Scripts\python.exe"
$VenvAlembic = Join-Path $ProjectRoot ".venv\Scripts\alembic.exe"
if (-not (Test-Path -LiteralPath $VenvPython)) {
    if ($SkipInstall) {
        throw "Virtual environment .venv not found. Re-run without -SkipInstall."
    }
    $SysPy = Get-SystemPython
    Write-Step "Creating Python virtual environment (.venv)..."
    & $SysPy.Exe @($SysPy.Args + @("-m", "venv", ".venv"))
    if ($LASTEXITCODE -ne 0) { throw "Failed to create Python virtual environment." }
}

if (-not $SkipInstall) {
    Write-Step "Ensuring backend dependencies from requirements.txt are installed..."
    & $VenvPython -m pip install --disable-pip-version-check -q -r "requirements.txt"
    if ($LASTEXITCODE -ne 0) { throw "Failed to install Python dependencies from requirements.txt." }
}

# 5. Bootstrap .env without exposing secrets
$EnvFile = Join-Path $ProjectRoot ".env"
$EnvExample = Join-Path $ProjectRoot ".env.example"
if (-not (Test-Path -LiteralPath $EnvFile)) {
    if (-not (Test-Path -LiteralPath $EnvExample)) {
        throw ".env.example is missing."
    }
    Write-Step "Creating local .env from .env.example (generating a random JWT_SECRET_KEY)..."
    $SecretKey = (& $VenvPython -c "import secrets; print(secrets.token_urlsafe(48))").Trim()
    $EnvContent = Get-Content -LiteralPath $EnvExample -Raw
    $EnvContent = $EnvContent -replace "JWT_SECRET_KEY=replace_with_a_strong_random_secret", "JWT_SECRET_KEY=$SecretKey"
    Set-Content -LiteralPath $EnvFile -Value $EnvContent -Encoding UTF8
    Remove-Variable SecretKey
    Write-Ok "Created .env (gitignored; do not commit this file)."
}

# 6. Bootstrap frontend\.env.local & npm packages if frontend is enabled
if ($HasFrontend) {
    if (-not (Get-Command "npm.cmd" -ErrorAction SilentlyContinue) -and -not (Get-Command "npm" -ErrorAction SilentlyContinue)) {
        throw "Node.js / npm was not found on PATH. Install Node.js 20+ from https://nodejs.org/ or run with -NoFrontend."
    }
    $FrontendEnvLocal = Join-Path $FrontendDir ".env.local"
    $FrontendEnvExample = Join-Path $FrontendDir ".env.example"
    if ((-not (Test-Path -LiteralPath $FrontendEnvLocal)) -and (Test-Path -LiteralPath $FrontendEnvExample)) {
        Copy-Item -LiteralPath $FrontendEnvExample -Destination $FrontendEnvLocal
        Write-Ok "Created frontend\.env.local from frontend\.env.example."
    }
    if ((-not $SkipInstall) -and (-not (Test-Path -LiteralPath (Join-Path $FrontendDir "node_modules")))) {
        Write-Step "Installing frontend npm dependencies..."
        Push-Location -LiteralPath $FrontendDir
        try {
            & npm.cmd install --no-audit --no-fund
            if ($LASTEXITCODE -ne 0) { throw "npm install failed in frontend\." }
        } finally {
            Pop-Location
        }
    }
}

# 7. Run Alembic database migrations
Write-Step "Running Alembic database migrations..."
if (Test-Path -LiteralPath $VenvAlembic) {
    & $VenvAlembic upgrade head
} else {
    & $VenvPython -m alembic upgrade head
}
if ($LASTEXITCODE -ne 0) {
    throw "Alembic migration failed. If you previously created pr_sentinel.db without Alembic, delete/back up pr_sentinel.db or verify DATABASE_URL in .env."
}

# 8. Start FastAPI backend with Uvicorn
$UvicornArgs = @("-m", "uvicorn", "backend.main:app", "--host", $BackendHost, "--port", "$BackendPort")
if (-not $NoReload) {
    $UvicornArgs += "--reload"
}

Write-Step "Starting FastAPI backend at $BackendUrl ..."
$BackendProc = Start-Process `
    -FilePath $VenvPython `
    -ArgumentList $UvicornArgs `
    -WorkingDirectory $ProjectRoot `
    -RedirectStandardOutput $BackendLog `
    -RedirectStandardError $BackendErrLog `
    -WindowStyle Hidden `
    -PassThru

if (-not (Wait-HttpOk -Url $HealthUrl -TimeoutSeconds 30)) {
    Stop-Process -Id $BackendProc.Id -Force -ErrorAction SilentlyContinue
    Write-Host "Backend stderr log ($BackendErrLog):" -ForegroundColor Red
    if (Test-Path -LiteralPath $BackendErrLog) { Get-Content -LiteralPath $BackendErrLog -Tail 30 }
    throw "Backend failed to pass health check at $HealthUrl."
}
Write-Ok "Backend is healthy at $HealthUrl (PID: $($BackendProc.Id))"

# 9. Start Next.js frontend dev server
$FrontendPid = $null
if ($HasFrontend) {
    Write-Step "Starting Next.js frontend dev server at $FrontendUrl ..."
    $env:BACKEND_INTERNAL_URL = $BackendUrl
    $FrontendProc = Start-Process `
        -FilePath "cmd.exe" `
        -ArgumentList @("/c", "npm.cmd run dev -- -p $FrontendPort") `
        -WorkingDirectory $FrontendDir `
        -RedirectStandardOutput $FrontendLog `
        -RedirectStandardError $FrontendErrLog `
        -WindowStyle Hidden `
        -PassThru
    $FrontendPid = $FrontendProc.Id

    if (-not (Wait-HttpOk -Url "http://127.0.0.1:${FrontendPort}" -TimeoutSeconds 60)) {
        Write-Warn "Frontend did not respond within 60s. Check logs: $FrontendLog and $FrontendErrLog"
    } else {
        Write-Ok "Frontend is ready at $FrontendUrl (PID: $FrontendPid)"
    }
}

# 10. Save PIDs for stop.ps1
$State = [ordered]@{
    started_at    = (Get-Date).ToString("o")
    backend_pid   = $BackendProc.Id
    backend_port  = $BackendPort
    frontend_pid  = $FrontendPid
    frontend_port = if ($HasFrontend) { $FrontendPort } else { $null }
}
$State | ConvertTo-Json | Set-Content -LiteralPath $PidFile -Encoding UTF8

Write-Host ""
Write-Host "==========================================================" -ForegroundColor DarkGray
Write-Host " PR Sentinel AI is running locally" -ForegroundColor Green
Write-Host "==========================================================" -ForegroundColor DarkGray
Write-Host " Backend API   : $BackendUrl"
Write-Host " Health Check  : $HealthUrl"
Write-Host " OpenAPI Docs  : $DocsUrl"
if ($HasFrontend) {
    Write-Host " Frontend UI   : $FrontendUrl"
}
Write-Host " Logs          : $RuntimeDir"
Write-Host " Stop Command  : .\stop.ps1"
Write-Host "==========================================================" -ForegroundColor DarkGray

if ($OpenBrowser) {
    $Target = if ($HasFrontend) { $FrontendUrl } else { $DocsUrl }
    Start-Process $Target
}
