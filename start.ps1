# Start BankShield from this checkout: powershell -ExecutionPolicy Bypass -File .\start.ps1
$ErrorActionPreference = 'Stop'
$rootDir = $PSScriptRoot
$pythonExe = Join-Path $rootDir '.venv\Scripts\python.exe'
$frontendDir = Join-Path $rootDir 'frontend'
$redisExe = Join-Path $rootDir 'redis\redis-server.exe'
$logDir = Join-Path $rootDir 'tmp\logs'
$uploadDir = Join-Path $rootDir 'tmp\uploads'
$workDir = Join-Path $rootDir 'tmp\work'

function Test-LocalPort([int]$port) {
    $client = [System.Net.Sockets.TcpClient]::new()
    try {
        $pending = $client.BeginConnect('127.0.0.1', $port, $null, $null)
        if (-not $pending.AsyncWaitHandle.WaitOne(1000)) { return $false }
        $client.EndConnect($pending)
        return $true
    } catch { return $false }
    finally { $client.Close() }
}

function Start-LoggedProcess($name, $exe, $arguments, $directory) {
    $stdout = Join-Path $logDir "$name.out.log"
    $stderr = Join-Path $logDir "$name.err.log"
    $process = Start-Process -FilePath $exe -ArgumentList $arguments `
        -WorkingDirectory $directory -WindowStyle Hidden `
        -RedirectStandardOutput $stdout -RedirectStandardError $stderr -PassThru
    Write-Host "Started $name (PID $($process.Id)); logs: $logDir"
}

if (-not (Test-Path $pythonExe)) {
    throw "Python environment missing at $pythonExe. Create it with: py -m venv .venv"
}
$nodeExe = (Get-Command node.exe -ErrorAction SilentlyContinue).Source
if (-not $nodeExe -or -not (Test-Path (Join-Path $frontendDir 'node_modules\vite\bin\vite.js'))) {
    throw 'Node.js or frontend packages missing. Run npm install in frontend.'
}
foreach ($path in @($logDir, $uploadDir, $workDir)) {
    New-Item -ItemType Directory -Path $path -Force | Out-Null
}

# The .env example uses Linux /tmp paths. Override them for Windows services.
$env:APP_UPLOAD_DIR = $uploadDir
$env:APP_WORK_DIR = $workDir
# Allow large bank APKs (some are ~170 MB). Overrides any value in .env.
$env:APP_MAX_APK_SIZE_MB = '250'

if (-not (Test-LocalPort 27017)) {
    $mongoExe = (Get-Command mongod.exe -ErrorAction SilentlyContinue).Source
    if (-not $mongoExe) { throw 'MongoDB is unavailable on localhost:27017 and mongod.exe is not on PATH.' }
    $mongoDir = Join-Path $rootDir 'tmp\mongodb'
    New-Item -ItemType Directory -Path $mongoDir -Force | Out-Null
    Start-LoggedProcess 'mongodb' $mongoExe @('--dbpath', "`"$mongoDir`"", '--bind_ip', '127.0.0.1', '--port', '27017') $rootDir
    Start-Sleep -Seconds 2
}
if (-not (Test-LocalPort 27017)) { throw "MongoDB did not start. Check $logDir\mongodb.err.log" }

if (-not (Test-LocalPort 6379)) {
    if (-not (Test-Path $redisExe)) { throw "Redis binary missing: $redisExe" }
    Start-LoggedProcess 'redis' $redisExe @('--bind', '127.0.0.1', '--port', '6379') $rootDir
    Start-Sleep -Seconds 2
}
if (-not (Test-LocalPort 6379)) { throw "Redis did not start. Check $logDir\redis.err.log" }

if (-not (Test-LocalPort 8000)) {
    Start-LoggedProcess 'backend' $pythonExe @('-m', 'uvicorn', 'backend.main:app', '--host', '127.0.0.1', '--port', '8000') $rootDir
}
$frontendPort = 5173
while (Test-LocalPort $frontendPort) {
    $frontendPort++
}
Start-LoggedProcess 'frontend' $nodeExe @('node_modules/vite/bin/vite.js', '--host', '127.0.0.1', '--port', "$frontendPort") $frontendDir

# The Celery worker has no listening port; inspect its command line so a
# second invocation does not create another consumer of the same queue.
$workerExists = Get-CimInstance Win32_Process -Filter "Name = 'python.exe'" -ErrorAction SilentlyContinue |
    Where-Object { $_.CommandLine -like '*backend.worker.celery_app*' }
if (-not $workerExists) {
    Start-LoggedProcess 'worker' $pythonExe @('-m', 'celery', '-A', 'backend.worker.celery_app', 'worker',
        '--loglevel=info', '--queues=analysis', '--concurrency=1', '--pool=solo') $rootDir
}

Write-Host "Frontend: http://localhost:$frontendPort/"
Write-Host 'API docs: http://localhost:8000/docs'
Write-Host 'Health:   http://localhost:8000/health'
Write-Host "Logs:     $logDir"
