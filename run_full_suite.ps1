# Full test suite runner -- run from repo root in PowerShell
# Usage: .\run_full_suite.ps1
# Runs all tests/ml/ test files, captures output to run_full_suite_results.txt

Set-Location $PSScriptRoot

$python = ".\.venv\Scripts\python.exe"
$results = "run_full_suite_results.txt"

# Ensure dependencies
$numpyCheck = & $python -c "import numpy" 2>&1
if ($LASTEXITCODE -ne 0) {
    Write-Host "numpy not found -- installing ml+xgboost extras..." -ForegroundColor Yellow
    & $python -m pip install -e ".[ml,xgboost]" --quiet
    if ($LASTEXITCODE -ne 0) { Write-Error "pip install failed."; exit 1 }
    Write-Host "Dependencies installed." -ForegroundColor Green
}

Write-Host "Running full test suite (all tests/ml/ files)..." -ForegroundColor Cyan

& $python -m pytest tests/ml/ -v --tb=short 2>&1 | Tee-Object -FilePath $results

$exitCode = $LASTEXITCODE
Write-Host ""
Write-Host "Results saved to $results" -ForegroundColor Cyan
exit $exitCode
