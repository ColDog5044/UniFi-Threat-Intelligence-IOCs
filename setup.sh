#!/bin/bash
# Quick setup script for UniFi Threat Intelligence IOC Manager

echo "==================================="
echo "UniFi Threat Intelligence IOC Manager"
echo "Quick Setup"
echo "==================================="
echo ""

# Check for Python 3
if ! command -v python3 &> /dev/null; then
    echo "Error: Python 3 is not installed"
    echo "Please install Python 3.7 or higher"
    exit 1
fi

echo "✓ Python 3 found: $(python3 --version)"
echo ""

# Install dependencies
echo "Installing Python dependencies..."
pip3 install -r requirements.txt

if [ $? -ne 0 ]; then
    echo "Error: Failed to install dependencies"
    exit 1
fi

echo "✓ Dependencies installed"
echo ""

# Setup configuration
if [ ! -f config.yaml ]; then
    echo "Creating config.yaml from template..."
    cp config.example.yaml config.yaml
    echo "✓ config.yaml created"
    echo ""
    echo "⚠️  IMPORTANT: Please edit config.yaml with your UniFi API credentials:"
    echo "   - api_key"
    echo "   - console_id"
    echo "   - site_id"
    echo ""
else
    echo "✓ config.yaml already exists"
    echo ""
fi

# Test run
echo "Would you like to run a dry-run test? (y/n)"
read -r response

if [[ "$response" =~ ^([yY][eE][sS]|[yY])$ ]]; then
    echo ""
    echo "Running dry-run test..."
    python3 unifi_threat_intel.py --dry-run --debug
fi

echo ""
echo "==================================="
echo "Setup complete!"
echo "==================================="
echo ""
echo "Next steps:"
echo "1. Edit config.yaml with your UniFi API credentials"
echo "2. Run: python3 unifi_threat_intel.py --dry-run"
echo "3. When ready: python3 unifi_threat_intel.py"
echo ""
echo "To schedule daily updates, add to crontab:"
echo "0 2 * * * cd $(pwd) && python3 unifi_threat_intel.py"
echo ""
