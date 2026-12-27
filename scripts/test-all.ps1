# CI-friendly test runner for HAProxy schema + VS Code extension
$ErrorActionPreference = "Stop"
$ToolsRoot = Split-Path -Parent $PSScriptRoot
Push-Location $ToolsRoot
try {
Write-Host "== haproxy_schema pytest (with coverage report) =="
uv run pytest -q
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
} finally {
  Pop-Location
}

$VscodeDir = Join-Path (Split-Path -Parent $ToolsRoot) "haproxy-vscode"
if (-not (Test-Path (Join-Path $VscodeDir "package.json"))) {
  Write-Host "== haproxy-vscode skipped (sibling repo not found) =="
  exit 0
}

Write-Host "== grammar coverage checks =="
$ExtraDir = Join-Path (Split-Path -Parent $ToolsRoot) "haproxy-extra-versions"
foreach ($ExtensionDir in @($VscodeDir, $ExtraDir)) {
  foreach ($Schema in Get-ChildItem -ErrorAction SilentlyContinue (Join-Path $ExtensionDir "schemas/*.schema.json")) {
    uv run --directory $ToolsRoot haproxy-schema check-grammar --schema $Schema.FullName
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
  }
}

Write-Host "== haproxy-vscode npm test =="
Push-Location $VscodeDir
npm test
$code = $LASTEXITCODE
Pop-Location
if ($code -ne 0) { exit $code }

if (Test-Path (Join-Path $ExtraDir "package.json")) {
  Write-Host "== haproxy-extra-versions npm test =="
  Push-Location $ExtraDir
  npm test
  $code = $LASTEXITCODE
  Pop-Location
}
exit $code
