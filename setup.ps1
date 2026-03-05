# Quick Setup Script for Windows
# UniFi Threat Intelligence IOC Manager

Write-Host "===================================" -ForegroundColor Cyan
Write-Host "UniFi Threat Intelligence IOC Manager" -ForegroundColor Cyan
Write-Host "Quick Setup" -ForegroundColor Cyan
Write-Host "===================================" -ForegroundColor Cyan
Write-Host ""

# Check for Python 3
$pythonCmd = Get-Command python -ErrorAction SilentlyContinue
if (-not $pythonCmd) {
    Write-Host "Error: Python 3 is not installed" -ForegroundColor Red
    Write-Host "Please install Python 3.7 or higher from https://www.python.org/"
    exit 1
}

$pythonVersion = & python --version 2>&1
Write-Host "✓ Python found: $pythonVersion" -ForegroundColor Green
Write-Host ""

# Install dependencies
Write-Host "Installing Python dependencies..." -ForegroundColor Yellow
pip install -r requirements.txt

if ($LASTEXITCODE -ne 0) {
    Write-Host "Error: Failed to install dependencies" -ForegroundColor Red
    exit 1
}

Write-Host "✓ Dependencies installed" -ForegroundColor Green
Write-Host ""

# Setup configuration
if (-not (Test-Path "config.yaml")) {
    Write-Host "Creating config.yaml from template..." -ForegroundColor Yellow
    Copy-Item "config.example.yaml" "config.yaml"
    Write-Host "✓ config.yaml created" -ForegroundColor Green
    Write-Host ""
    Write-Host "⚠️  IMPORTANT: Please edit config.yaml with your UniFi API credentials:" -ForegroundColor Yellow
    Write-Host "   - api_key" -ForegroundColor Yellow
    Write-Host "   - console_id" -ForegroundColor Yellow
    Write-Host "   - site_id" -ForegroundColor Yellow
    Write-Host ""
} else {
    Write-Host "✓ config.yaml already exists" -ForegroundColor Green
    Write-Host ""
}

# Test run
Write-Host "Would you like to run a dry-run test? (y/n): " -NoNewline
$response = Read-Host

if ($response -match '^[Yy]') {
    Write-Host ""
    Write-Host "Running dry-run test..." -ForegroundColor Yellow
    python unifi_threat_intel.py --dry-run --debug
}

Write-Host ""
Write-Host "===================================" -ForegroundColor Cyan
Write-Host "Setup complete!" -ForegroundColor Cyan
Write-Host "===================================" -ForegroundColor Cyan
Write-Host ""
Write-Host "Next steps:" -ForegroundColor Yellow
Write-Host "1. Edit config.yaml with your UniFi API credentials"
Write-Host "2. Run: python unifi_threat_intel.py --dry-run"
Write-Host "3. When ready: python unifi_threat_intel.py"
Write-Host ""
Write-Host "To schedule daily updates, use Windows Task Scheduler:" -ForegroundColor Yellow
Write-Host "Run: 'taskscheduler.msc' and create a new task with:"
Write-Host "Program: python.exe"
Write-Host "Arguments: unifi_threat_intel.py"
Write-Host "Start in: $PWD"
Write-Host ""
