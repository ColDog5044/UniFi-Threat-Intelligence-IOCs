# Quick Start Guide

## 5-Minute Setup

### Step 1: Get Your UniFi API Credentials

1. **Log into your UniFi Console**: https://console.ui.com/
2. **Navigate to Settings** → **API**
3. **Create a new API Key**:
   - Name: "Threat Intelligence Script"
   - Permissions: Select appropriate permissions (Network management)
   - Copy the API key (you won't see it again!)
4. **Note your Console ID**: 
   - Found in your browser URL: `https://console.ui.com/console/{THIS-IS-YOUR-CONSOLE-ID}/...`

### Step 2: Install the Script

#### On Linux/macOS:
```bash
# Clone the repository
git clone https://github.com/yourusername/UniFi-Threat-Intelligence-IOCs.git
cd UniFi-Threat-Intelligence-IOCs

# Run the setup script
chmod +x setup.sh
./setup.sh
```

#### On Windows (PowerShell):
```powershell
# Clone the repository
git clone https://github.com/yourusername/UniFi-Threat-Intelligence-IOCs.git
cd UniFi-Threat-Intelligence-IOCs

# Run the setup script
.\setup.ps1
```

#### Manual Installation:
```bash
# Install dependencies
pip install -r requirements.txt

# Copy configuration template
cp config.example.yaml config.yaml
```

### Step 3: Configure

Edit `config.yaml`:

```yaml
unifi:
  api_key: "paste-your-api-key-here"
  console_id: "paste-your-console-id-here"
  site_id: "default"  # Usually "default", check your UniFi Console
```

**That's it for required settings!** The defaults are sensible for most users.

### Step 4: Test Run

```bash
# Dry run to test everything works
python unifi_threat_intel.py --dry-run

# If it looks good, run for real
python unifi_threat_intel.py
```

### Step 5: Automate (Optional)

#### Linux/macOS Cron:
```bash
# Edit crontab
crontab -e

# Add this line to run daily at 2 AM
0 2 * * * cd /path/to/UniFi-Threat-Intelligence-IOCs && python3 unifi_threat_intel.py
```

#### Windows Task Scheduler:
```powershell
# Create scheduled task (run as Administrator)
$action = New-ScheduledTaskAction `
    -Execute 'python.exe' `
    -Argument 'unifi_threat_intel.py' `
    -WorkingDirectory 'C:\path\to\UniFi-Threat-Intelligence-IOCs'

$trigger = New-ScheduledTaskTrigger -Daily -At 2am

Register-ScheduledTask `
    -Action $action `
    -Trigger $trigger `
    -TaskName "UniFi Threat Intel" `
    -Description "Daily threat intelligence update"
```

## What Happens When You Run It?

1. **Fetches** ~4,500 known malicious IP addresses/subnets from FireHOL
2. **Filters** out private networks (10.x, 192.168.x, etc.) and reserved ranges
3. **Creates** a Network List called "Threat-Intelligence-Blocklist" in your UniFi Controller
4. **Creates** firewall rules for each zone to block traffic to/from these IPs
5. **Logs** everything to console and/or log file

## Expected Output

```
2026-03-05 10:30:15 - __main__ - INFO - ============================================================
2026-03-05 10:30:15 - __main__ - INFO - UniFi Threat Intelligence IOC Manager
2026-03-05 10:30:15 - __main__ - INFO - ============================================================
2026-03-05 10:30:15 - __main__ - INFO - Step 1: Fetching threat intelligence IOCs
2026-03-05 10:30:16 - ioc_fetcher - INFO - Fetching IOC list from: https://raw.githubusercontent.com/...
2026-03-05 10:30:17 - ioc_fetcher - INFO - Successfully fetched 245678 bytes
2026-03-05 10:30:17 - ioc_fetcher - INFO - Parsing complete: 4574 valid IOCs extracted
2026-03-05 10:30:17 - __main__ - INFO - Step 2: Initializing UniFi API client
2026-03-05 10:30:17 - __main__ - INFO - Step 3: Updating threat intelligence network list
2026-03-05 10:30:18 - unifi_api - INFO - Updating network group: Threat-Intelligence-Blocklist
2026-03-05 10:30:19 - __main__ - INFO - Step 4: Updating firewall rules
2026-03-05 10:30:20 - unifi_api - INFO - Found 3 firewall zones
2026-03-05 10:30:21 - unifi_api - INFO - Successfully updated firewall rule for zone: WAN
2026-03-05 10:30:22 - unifi_api - INFO - Successfully updated firewall rule for zone: LAN
2026-03-05 10:30:23 - unifi_api - INFO - Successfully updated firewall rule for zone: Guest
2026-03-05 10:30:23 - __main__ - INFO - ============================================================
2026-03-05 10:30:23 - __main__ - INFO - Completed successfully!
2026-03-05 10:30:23 - __main__ - INFO - ============================================================
```

## Customization

### Change the Update Schedule

Edit the cron expression in your crontab:
```bash
# Every 6 hours
0 */6 * * * cd /path/to/script && python3 unifi_threat_intel.py

# Every day at midnight
0 0 * * * cd /path/to/script && python3 unifi_threat_intel.py

# Every Monday at 3 AM
0 3 * * 1 cd /path/to/script && python3 unifi_threat_intel.py
```

### Change What Gets Blocked

Edit `config.yaml`:
```yaml
threat_intelligence:
  filter:
    skip_rfc1918: true      # false to block private IPs (not recommended!)
    skip_reserved: true     # false to block reserved ranges (not recommended!)
    max_entries: 10000      # Increase if needed (check UniFi limits)
```

### Add More Threat Sources

```yaml
threat_intelligence:
  sources:
    - name: "FireHOL Level 1"
      url: "https://raw.githubusercontent.com/firehol/blocklist-ipsets/refs/heads/master/firehol_level1.netset"
      enabled: true
    
    - name: "FireHOL Level 2"  # More aggressive blocking
      url: "https://raw.githubusercontent.com/firehol/blocklist-ipsets/refs/heads/master/firehol_level2.netset"
      enabled: false  # Set to true to enable
```

### Change Firewall Rule Behavior

```yaml
firewall:
  rule_prefix: "Block-TI-"    # Prefix for rule names
  rule_action: "DROP"         # or "REJECT" to send ICMP unreachable
  auto_create_rules: true     # false to disable automatic rule creation
```

## Troubleshooting

### Script runs but nothing happens
- Check you're not in dry-run mode
- Verify API credentials are correct
- Check logs for errors: `tail -f unifi_threat_intel.log`

### "No IOCs fetched" error
- Check internet connection
- Try accessing the URL manually in a browser
- Check if the IOC source is temporarily down

### Firewall rules not created
- Verify `auto_create_rules: true` in config
- Check that your API key has firewall management permissions
- Look for specific error messages in the log

### Too many IPs being blocked
- Reduce `max_entries` in config
- Use only Level 1 blocklist (not Level 2 or 3)
- Review the blocklist content before applying

## Need Help?

1. **Check the logs**: `cat unifi_threat_intel.log`
2. **Run in debug mode**: `python unifi_threat_intel.py --debug`
3. **Test with dry run**: `python unifi_threat_intel.py --dry-run --debug`
4. **Open an issue**: https://github.com/yourusername/UniFi-Threat-Intelligence-IOCs/issues

## Security Notes

- ⚠️ **Keep your API key secure**: Don't commit `config.yaml` to git
- ⚠️ **Test in dry-run first**: Always test before applying to production
- ⚠️ **Monitor firewall rules**: Ensure legitimate traffic isn't blocked
- ⚠️ **Keep logs**: Set appropriate log retention for auditing
