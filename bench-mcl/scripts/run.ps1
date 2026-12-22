# Builds both executables, runs all tests, counts operations, measures, and analyses.
#   powershell -ExecutionPolicy Bypass -File scripts\run.ps1            full run (1000 rounds)
#   powershell -ExecutionPolicy Bypass -File scripts\run.ps1 -Quick     short trial, not for the paper
param([switch]$Quick, [int]$Rounds = 1000, [int]$SlowRounds = 100, [string]$Out = "")
$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "..")
if ($Quick) { $Rounds = 40; $SlowRounds = 5 }
if (-not (Get-Command dotnet -ErrorAction SilentlyContinue)) { Write-Host "The .NET 8 SDK is missing. See README.md, section 1."; exit 1 }
if ($Out -eq "") { $Out = Join-Path "results" (Get-Date -Format "yyyy-MM-dd-HHmmss") }

function Step($what, [scriptblock]$run) { Write-Host "== $what"; & $run; if ($LASTEXITCODE -ne 0) { Write-Host "Stopped: $what failed."; exit 1 } }
Step "build, timing version"   { dotnet build -c Release -v q --nologo }
Step "build, counting version" { dotnet build -c Release -p:Count=true -v q --nologo }
Step "tests and operation counts" { dotnet bin-count\TbibeCount.dll count --out $Out }

# Machine details that the program itself cannot read.
$info = [ordered]@{
  cpu = @(Get-CimInstance Win32_Processor | Select-Object Name, NumberOfCores, NumberOfLogicalProcessors, MaxClockSpeed)
  memory = @(Get-CimInstance Win32_PhysicalMemory | Select-Object Capacity, Speed, ConfiguredClockSpeed)
  windows = Get-CimInstance Win32_OperatingSystem | Select-Object Caption, Version, BuildNumber
  power_plan = "$(powercfg /getactivescheme)"
  on_battery = [bool](Get-CimInstance Win32_Battery -ErrorAction SilentlyContinue | Where-Object BatteryStatus -eq 1)
  antivirus = @(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction SilentlyContinue | Select-Object displayName, productState)
  mcl_dll_sha256 = (Get-FileHash bin\mcl.dll -Algorithm SHA256).Hash
}
$info | ConvertTo-Json -Depth 4 | Out-File -Encoding utf8 (Join-Path $Out "windows_info.json")
if ($info.on_battery) { Write-Host "WARNING: running on battery; plug in the power supply for valid timings." }

Step "tests, microbenchmarks and timings" { dotnet bin\TbibeBench.dll bench --rounds $Rounds --slow-rounds $SlowRounds --out $Out }
if (Get-Command python -ErrorAction SilentlyContinue) {
  # Windows PowerShell 5.1 turns redirected stderr into an error under "Stop".
  $ErrorActionPreference = "Continue"
  python -c "import numpy, matplotlib" 2>$null
  if ($LASTEXITCODE -eq 0) { Step "analysis and figures" { python scripts\analyze.py $Out } }
  else { Write-Host "Python lacks numpy or matplotlib: python -m pip install -r scripts\requirements.txt, then python scripts\analyze.py $Out" }
} else { Write-Host "Python was not found. The measurements are complete; run scripts\analyze.py on $Out later." }
Write-Host "Results are in $Out"
