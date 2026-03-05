# UniFi Threat Intelligence IOC Manager

A modular Python script that automatically fetches threat intelligence Indicators of Compromise (IOCs) and integrates them with UniFi Network to block malicious traffic through firewall rules.

## Features

- 🔄 **Automated IOC Updates**: Fetch threat intelligence from public sources
- 🛡️ **UniFi Integration**: Create and update network lists and firewall rules via UniFi Network API
- 🎯 **Smart Filtering**: Filter out RFC 1918 private networks and reserved IP ranges
- 🔧 **Modular Design**: Easy to extend with additional IOC sources
- 📊 **Comprehensive Logging**: Track all operations with configurable logging levels
- 🧪 **Dry Run Mode**: Test changes before applying them
- ⚙️ **YAML Configuration**: Easy-to-manage configuration file
- 🕒 **Cron-Ready**: Designed to run as a scheduled job

## Architecture

The project consists of three main modules:

1. **ioc_fetcher.py**: Fetches and parses IOC lists from various sources
2. **unifi_api.py**: Handles all UniFi Network API interactions
3. **unifi_threat_intel.py**: Main orchestration script that ties everything together

## Prerequisites

- Python 3.7 or higher
- UniFi Network Controller with API access
- UniFi API Key ([How to get an API key](https://developer.ui.com/))

## Installation

1. Clone this repository:
```bash
git clone https://github.com/yourusername/UniFi-Threat-Intelligence-IOCs.git
cd UniFi-Threat-Intelligence-IOCs
```

2. Install required Python packages:
```bash
pip install -r requirements.txt
```

3. Copy the example configuration and edit it with your settings:
```bash
cp config.example.yaml config.yaml
# Edit config.yaml with your UniFi API credentials
```

## Configuration

Edit `config.yaml` with your settings:

```yaml
unifi:
  api_key: "YOUR_API_KEY_HERE"      # Your UniFi API Key
  console_id: "YOUR_CONSOLE_ID"      # Your Console ID
  site_id: "default"                 # Usually "default"

threat_intelligence:
  sources:
    - name: "FireHOL Level 1"
      url: "https://raw.githubusercontent.com/firehol/blocklist-ipsets/refs/heads/master/firehol_level1.netset"
      enabled: true
  
  network_list_name: "Threat-Intelligence-Blocklist"
  
  filter:
    skip_rfc1918: true      # Skip private networks (10.0.0.0/8, etc.)
    skip_reserved: true     # Skip reserved ranges (0.0.0.0/8, etc.)
    max_entries: 10000      # Maximum IOCs to process

firewall:
  rule_prefix: "Block-TI-"
  rule_action: "DROP"       # DROP or REJECT
  auto_create_rules: true
```

### Getting Your UniFi API Credentials

1. **API Key**: Generate from your UniFi Console
   - Log into your UniFi Console
   - Go to Settings → API
   - Create a new API key with appropriate permissions

2. **Console ID**: Found in your UniFi Console URL
   - Format: `https://console.ui.com/console/{consoleId}/...`

3. **Site ID**: Usually `default` for most installations

## Usage

### Basic Usage

Run the script:
```bash
python unifi_threat_intel.py
```

### Command Line Options

```bash
# Use a custom configuration file
python unifi_threat_intel.py -c custom_config.yaml

# Dry run mode (test without making changes)
python unifi_threat_intel.py --dry-run

# Enable debug logging
python unifi_threat_intel.py --debug

# Combine options
python unifi_threat_intel.py --dry-run --debug
```

### Setting Up as a Cron Job

To run the script daily at 2 AM:

1. Edit your crontab:
```bash
crontab -e
```

2. Add the following line:
```bash
0 2 * * * cd /path/to/UniFi-Threat-Intelligence-IOCs && /usr/bin/python3 unifi_threat_intel.py >> /var/log/unifi_ti.log 2>&1
```

For Windows Task Scheduler:
```powershell
# Create a scheduled task
$action = New-ScheduledTaskAction -Execute 'python.exe' -Argument 'C:\path\to\unifi_threat_intel.py' -WorkingDirectory 'C:\path\to\UniFi-Threat-Intelligence-IOCs'
$trigger = New-ScheduledTaskTrigger -Daily -At 2am
Register-ScheduledTask -Action $action -Trigger $trigger -TaskName "UniFi Threat Intel Update" -Description "Daily threat intelligence update"
```

## How It Works

1. **Fetch IOCs**: Downloads threat intelligence lists from configured sources
2. **Parse & Filter**: Extracts valid IP addresses/subnets, filtering out:
   - Comment lines (starting with `#`)
   - RFC 1918 private networks (optional)
   - Reserved IP ranges (optional)
   - Duplicate entries
3. **Create Network List**: Creates or updates a UniFi Network List (address group) with the IOCs
4. **Update Firewall Rules**: Automatically creates/updates firewall rules for each zone to:
   - Block outbound traffic to malicious IPs
   - Block inbound traffic from malicious IPs

## Threat Intelligence Sources

### Default Source: FireHOL Level 1

The default configuration uses FireHOL Level 1, which provides:
- Maximum protection with minimum false positives
- Aggregated from multiple sources (DShield, Feodo, Spamhaus, etc.)
- Updated frequently
- ~4,500-5,000 malicious subnets

### Adding Additional Sources

You can add more IOC sources in `config.yaml`:

```yaml
threat_intelligence:
  sources:
    - name: "FireHOL Level 1"
      url: "https://raw.githubusercontent.com/firehol/blocklist-ipsets/refs/heads/master/firehol_level1.netset"
      enabled: true
    
    - name: "Custom Blocklist"
      url: "https://example.com/your-blocklist.txt"
      enabled: true
```

## Logging

Logs are written to both console and file (if configured):

```yaml
logging:
  level: "INFO"                          # DEBUG, INFO, WARNING, ERROR
  log_file: "unifi_threat_intel.log"    # Log file path
  log_retention_days: 30
```

## Safety Features

- **Dry Run Mode**: Test changes without applying them
- **Validation**: Validates all IP addresses/subnets before processing
- **Error Handling**: Continues processing even if one source fails
- **RFC 1918 Filtering**: Prevents accidentally blocking private networks
- **Reserved Range Filtering**: Prevents blocking loopback, multicast, etc.

## Troubleshooting

### "Configuration file not found"
- Ensure you've copied `config.example.yaml` to `config.yaml`
- Check the file path

### "Missing required config field"
- Verify all required fields in `config.yaml` are filled in
- Ensure you've replaced placeholder values like `YOUR_API_KEY_HERE`

### "API request failed: 401"
- Check your API key is correct
- Verify the API key has appropriate permissions

### "API request failed: 404"
- Verify your Console ID and Site ID are correct
- Check that your UniFi Controller API version is compatible

### "No IOCs fetched"
- Check your internet connection
- Verify the IOC source URL is accessible
- Check logs for specific error messages

## API Documentation

This script uses the UniFi Network API v10.1.84+. For complete API documentation, visit:
https://developer.ui.com/network/

## Contributing

Contributions are welcome! Please feel free to submit a Pull Request.

## License

See [LICENSE](LICENSE) file for details.

## Disclaimer

This software is provided "as is" without warranty of any kind. Use at your own risk. Always test in a non-production environment first, especially with firewall rules that could impact network connectivity.

## Roadmap

- [ ] Support for additional IOC types (domains, URLs)
- [ ] Web UI for configuration management
- [ ] Email notifications for updates
- [ ] Statistics and reporting
- [ ] Integration with additional threat intelligence feeds
- [ ] Support for UniFi Dream Machine (UDM) local API

## Support

For issues, questions, or contributions, please open an issue on GitHub.
