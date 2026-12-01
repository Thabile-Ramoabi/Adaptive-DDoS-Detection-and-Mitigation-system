# DEF-002 test runner — run from the repo root in PowerShell
# Usage: .\run_def002_tests.ps1
Set-Location $PSScriptRoot
& ".\.venv\Scripts\python.exe" -m pytest `
    tests/ml/test_shap_report.py `
    tests/ml/test_compare_classifiers.py `
    tests/ml/test_alpha_sweep.py `
    tests/ml/test_mimicry.py `
    -v --tb=short 2>&1
