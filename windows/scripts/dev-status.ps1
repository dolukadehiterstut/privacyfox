param(
  [string]$Profile = "test"
)

$ErrorActionPreference = "Stop"
Write-Host "privacyFox Windows dev status (scaffold)"
Write-Host "Platform: Windows 11 target only"
Write-Host "This script does not install or modify WFP/service state yet."
Write-Host "Next: build/install native service, then run service + WFP integration tests in a Win11 VM."
