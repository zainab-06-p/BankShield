# BankShield - Start All Services + Frontend + Backend
# Run from project root: d:\New folder\BankShield

$ROOT   = "d:\New folder\BankShield"
$PYTHON = "C:\Users\zaina\AppData\Local\Programs\Python\Python311\python.exe"
$FRONTEND = "$ROOT\frontend"
$REDIS_DIR = "$ROOT\redis"
$REDIS_EXE = "$REDIS_DIR\redis-server.exe"

Write-Host "=======================================" -ForegroundColor Cyan
Write-Host "   BankShield - Starting All Services" -ForegroundColor Cyan
Write-Host "=======================================" -ForegroundColor Cyan

# --- Check Python ---
if (-not (Test-Path $PYTHON)) {
    Write-Host "[ERROR] Python not found at: $PYTHON" -ForegroundColor Red
    exit 1
}

# --- Check npm ---
$NPM = Get-Command npm -ErrorAction SilentlyContinue
if (-not $NPM) {
    Write-Host "[ERROR] npm not found. Install Node.js from https://nodejs.org/" -ForegroundColor Red
    exit 1
}

# --- Start Redis (portable) if not already running ---
$redisRunning = netstat -ano | Select-String ":6379"
if ($redisRunning) {
    Write-Host "[OK] Redis already running on port 6379" -ForegroundColor Green
} elseif (Test-Path $REDIS_EXE) {
    Write-Host "[1/4] Starting Redis (portable) on port 6379 ..." -ForegroundColor Green
    Start-Process $REDIS_EXE -ArgumentList "--port 6379" -WindowStyle Minimized
    Start-Sleep -Seconds 2
} else {
    Write-Host "[WARN] Redis not found at $REDIS_EXE - backend may fail on task queue" -ForegroundColor Yellow
    Write-Host "       Run setup.ps1 first to extract Redis, or install it manually." -ForegroundColor Yellow
}

# --- Check MongoDB service ---
$mongoService = Get-Service -Name MongoDB -ErrorAction SilentlyContinue
if ($mongoService -and $mongoService.Status -eq "Running") {
    Write-Host "[OK] MongoDB service is already running" -ForegroundColor Green
} elseif ($mongoService) {
    Write-Host "[2/4] Starting MongoDB service ..." -ForegroundColor Green
    Start-Service MongoDB -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 3
} else {
    Write-Host "[WARN] MongoDB service not found - backend will fail on DB calls" -ForegroundColor Yellow
    Write-Host "       Install MongoDB from: https://www.mongodb.com/try/download/community" -ForegroundColor Yellow
}

# --- Start Celery Worker ---
Write-Host "[3/5] Starting Celery Worker (APK analysis queue) ..." -ForegroundColor Green
$workerCmd = "cd '$ROOT'; Write-Host 'BankShield Celery Worker' -ForegroundColor Yellow; & '$PYTHON' -m celery -A backend.worker.celery_app worker --loglevel=info --queues=analysis --concurrency=1 --pool=solo"
Start-Process powershell -ArgumentList "-NoExit", "-Command", $workerCmd -WindowStyle Normal

Start-Sleep -Seconds 2

# --- Start Backend ---
Write-Host "[4/5] Starting Backend on http://localhost:8000 ..." -ForegroundColor Green
$backendCmd = "cd '$ROOT'; Write-Host 'BankShield Backend' -ForegroundColor Cyan; & '$PYTHON' -m uvicorn backend.main:app --reload --port 8000"
Start-Process powershell -ArgumentList "-NoExit", "-Command", $backendCmd -WindowStyle Normal

Start-Sleep -Seconds 3

# --- Start Frontend ---
Write-Host "[5/5] Starting Frontend on http://localhost:5173 ..." -ForegroundColor Green
$frontendCmd = "cd '$FRONTEND'; Write-Host 'BankShield Frontend' -ForegroundColor Magenta; npm run dev"
Start-Process powershell -ArgumentList "-NoExit", "-Command", $frontendCmd -WindowStyle Normal

Write-Host ""
Write-Host "---------------------------------------" -ForegroundColor DarkGray
Write-Host "  Redis    : localhost:6379"            -ForegroundColor White
Write-Host "  MongoDB  : localhost:27017"           -ForegroundColor White
Write-Host "  Backend  : http://localhost:8000"     -ForegroundColor White
Write-Host "  API Docs : http://localhost:8000/docs" -ForegroundColor White
Write-Host "  Frontend : http://localhost:5173"     -ForegroundColor White
Write-Host "---------------------------------------" -ForegroundColor DarkGray
Write-Host ""
Write-Host "All services started. Close windows or Ctrl+C to stop." -ForegroundColor Yellow
