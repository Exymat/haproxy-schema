# Regenerate haproxy_schema/dkall-<version>.txt using haproxy from WSL (or HAPROXY env).
param(
  [string]$Version = "3.2",
  [string]$Output = "",
  [string]$Haproxy = ""
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
$bashScript = Join-Path $PSScriptRoot "generate-dkall.sh"

function ConvertTo-WslPath([string]$Path) {
  $full = [System.IO.Path]::GetFullPath($Path)
  if ($full -match '^([A-Za-z]):[\\/](.*)$') {
    $drive = $Matches[1].ToLowerInvariant()
    $rest = $Matches[2] -replace '\\', '/'
    return "/mnt/$drive/$rest"
  }
  return ($full -replace '\\', '/')
}

function Quote-Bash([string]$Value) {
  return "'" + ($Value -replace "'", "'\''") + "'"
}

$wslScript = ConvertTo-WslPath $bashScript
$bashArgs = @((Quote-Bash $wslScript), (Quote-Bash $Version))
if ($Output) {
  $outputFull = if ([System.IO.Path]::IsPathRooted($Output)) {
    $Output
  } else {
    Join-Path (Get-Location).Path $Output
  }
  $bashArgs += Quote-Bash (ConvertTo-WslPath $outputFull)
}

$envPrefix = ""
if ($Haproxy) {
  $haproxyPath = if ($Haproxy -match '^[A-Za-z]:[\\/]') {
    ConvertTo-WslPath $Haproxy
  } else {
    $Haproxy -replace '\\', '/'
  }
  $envPrefix = "HAPROXY=$(Quote-Bash $haproxyPath) "
}

wsl bash -c "${envPrefix}$($bashArgs -join ' ')"
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
