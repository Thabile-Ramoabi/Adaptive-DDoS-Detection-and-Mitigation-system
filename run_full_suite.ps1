# Full test suite runner -- run from repo root in PowerShell
# Usage: .\run_full_suite.ps1
# Installs all extras, runs all tests/ml/ files, saves output to run_full_suite_results.txt

Set-Location $PSScriptRoot

$python = ".\.venv\Scripts\python.exe"
$results = "run_full_suite_results.txt"

# Ensure all required extras are installed
$checks = @{
    numpy  = "import numpy"
    river  = "import river"
    xgboost = "import xgboost"
}
$missing = @()
foreach ($pkg in $checks.Keys) {
    $check = & $python -c $checks[$pkg] 2>&1
    if ($LASTEXITCODE -ne 0) { $missing += $pkg }
}

if ($missing.Count -gt 0) {
    Write-Host "Missing packages: $($missing -join ', ') -- installing extras..." -ForegroundColor Yellow
    & $python -m pip install -e ".[ml,drift,xgboost]" --quiet
    if ($LASTEXITCODE -ne 0) {
        Write-Error "pip install failed. Aborting."
        exit 1
    }
    Write-Host "Dependencies installed." -ForegroundColor Green
}

Write-Host "Running full test suite (all tests/ml/ files)..." -ForegroundColor Cyan

# Use a local basetemp to avoid Windows Temp folder permission issues (WinError 5)
& $python -m pytest tests/ml/ -v --tb=short --continue-on-collection-errors --basetemp=.pytest_tmp 2>&1 | Tee-Object -FilePath $results

$exitCode = $LASTEXITCODE
Write-Host ""
Write-Host "Results saved to $results" -ForegroundColor Cyan
exit $exitCode
