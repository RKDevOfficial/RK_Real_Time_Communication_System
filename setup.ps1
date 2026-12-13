$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot
$env:PIP_CACHE_DIR = 'F:\RK_Python_Projects\Shared_Resources\Python_Cache'
if (-not (Test-Path .venv\Scripts\python.exe)) {
    python -m venv .venv
    if ($LASTEXITCODE -ne 0) { throw 'Virtual environment creation failed' }
}
& .\.venv\Scripts\python.exe -m pip install -r requirements.txt
if ($LASTEXITCODE -ne 0) { throw 'Dependency installation failed' }
& .\.venv\Scripts\python.exe -m pytest tests -q
if ($LASTEXITCODE -ne 0) { throw 'Tests failed' }
Write-Host 'Setup complete. Run .\.venv\Scripts\python.exe app.py' -ForegroundColor Green
