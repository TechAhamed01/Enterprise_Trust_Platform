# ==============================================================================
# Enterprise Trust Platform - Hyperledger Fabric 2.5 Provisioner (PowerShell)
# ==============================================================================
[CmdletBinding()]
param (
    [string]$Channel = "etp-channel",
    [switch]$Down,
    [switch]$UseWSL = $true
)

$ErrorActionPreference = "Stop"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot = Resolve-Path "$ScriptDir\..\.."
$TestNetDir = "$RepoRoot\fabric-samples\test-network"

Write-Host "========================================================================" -ForegroundColor Cyan
Write-Host " Enterprise Trust Platform - Hyperledger Fabric Network Provisioner" -ForegroundColor Cyan
Write-Host " Channel: $Channel" -ForegroundColor Cyan
Write-Host "========================================================================" -ForegroundColor Cyan

if ($Down) {
    Write-Host "Tearing down Fabric network..." -ForegroundColor Yellow
    if ($UseWSL) {
        wsl -d Ubuntu bash -c "cd /mnt/c/Enterprise-Trust-Platform/fabric-samples/test-network && ./network.sh down"
    } else {
        docker compose -f "$RepoRoot\docker-compose.fabric.yml" down -v
    }
    Write-Host "Fabric network stopped." -ForegroundColor Green
    return
}

if ($UseWSL) {
    Write-Host "Running setup via WSL Ubuntu..." -ForegroundColor Green
    $WslScript = "/mnt/c/Enterprise-Trust-Platform/infra/fabric/setup_fabric_network.sh"
    wsl -d Ubuntu bash -c "chmod +x $WslScript && export FABRIC_CHANNEL='$Channel' && $WslScript"
} else {
    Write-Host "Starting Docker Compose Fabric profile..." -ForegroundColor Green
    docker compose -f "$RepoRoot\docker-compose.fabric.yml" up -d
}

Write-Host "Setup completed successfully." -ForegroundColor Green

