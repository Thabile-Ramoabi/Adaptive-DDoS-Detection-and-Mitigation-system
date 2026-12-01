# DEF-002 test runner -- run from the repo root in PowerShell
# Usage: .\run_def002_tests.ps1
#
# Installs ml+xgboost extras if numpy is missing, then runs the DEF-002 suite.
Set-Location $PSScriptRoot

$python = ".\.venv\Scripts\python.exe"

# Check if numpy is available; install ml+xgboost extras if not
$numpyCheck = & $python -c "import numpy" 2>&1
if ($LASTEXITCODE -ne 0) {
    Write-Host "numpy not found -- installing ml+xgboost extras..." -ForegroundColor Yellow
    & $python -m pip install -e ".[ml,xgboost]" --quiet
    if ($LASTEXITCODE -ne 0) {
        Write-Error "pip install failed. Aborting."
        exit 1
    }
    Write-Host "Dependencies installed." -ForegroundColor Green
}

& $python -m pytest `
    tests/ml/test_shap_report.py `
    tests/ml/test_compare_classifiers.py `
    tests/ml/test_alpha_sweep.py `
    tests/ml/test_mimicry.py `
    -v --tb=short 2>&1
