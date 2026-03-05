#!/usr/bin/env python3
"""
UniFi Threat Intelligence IOC Manager
Main script to fetch threat intelligence IOCs and update UniFi firewall rules
"""

import argparse
import logging
import sys
import os
from datetime import datetime
from typing import List, Dict, Optional
import yaml

from ioc_fetcher import IOCFetcher, merge_ioc_lists
from unifi_api import UniFiAPIClient, UniFiAPIError


def setup_logging(log_level: str, log_file: Optional[str] = None) -> None:
    """
    Setup logging configuration
    
    Args:
        log_level: Logging level (DEBUG, INFO, WARNING, ERROR)
        log_file: Optional log file path
    """
    level = getattr(logging, log_level.upper(), logging.INFO)
    
    # Create formatter
    formatter = logging.Formatter(
        '%(asctime)s - %(name)s - %(levelname)s - %(message)s',
        datefmt='%Y-%m-%d %H:%M:%S'
    )
    
    # Console handler
    console_handler = logging.StreamHandler(sys.stdout)
    console_handler.setFormatter(formatter)
    
    handlers = [console_handler]
    
    # File handler if specified
    if log_file:
        file_handler = logging.FileHandler(log_file)
        file_handler.setFormatter(formatter)
        handlers.append(file_handler)
    
    # Configure root logger
    logging.basicConfig(
        level=level,
        handlers=handlers
    )


def load_config(config_path: str) -> Dict:
    """
    Load configuration from YAML file
    
    Args:
        config_path: Path to configuration file
        
    Returns:
        Configuration dictionary
    """
    logger = logging.getLogger(__name__)
    logger.info(f"Loading configuration from: {config_path}")
    
    try:
        with open(config_path, 'r') as f:
            config = yaml.safe_load(f)
        
        # Validate required fields
        required_fields = [
            ('unifi', 'api_key'),
            ('unifi', 'console_id'),
            ('unifi', 'site_id'),
        ]
        
        for section, field in required_fields:
            if section not in config or field not in config[section]:
                raise ValueError(f"Missing required config field: {section}.{field}")
            if not config[section][field] or config[section][field] == f"YOUR_{field.upper()}_HERE":
                raise ValueError(f"Please set {section}.{field} in {config_path}")
        
        logger.info("Configuration loaded successfully")
        return config
        
    except FileNotFoundError:
        logger.error(f"Configuration file not found: {config_path}")
        logger.error("Please copy config.example.yaml to config.yaml and fill in your values")
        raise
    except yaml.YAMLError as e:
        logger.error(f"Error parsing YAML configuration: {e}")
        raise
    except Exception as e:
        logger.error(f"Error loading configuration: {e}")
        raise


def fetch_all_iocs(config: Dict) -> List[str]:
    """
    Fetch IOCs from all configured sources
    
    Args:
        config: Configuration dictionary
        
    Returns:
        Merged list of IOCs
    """
    logger = logging.getLogger(__name__)
    
    # Get filter settings
    filter_config = config.get('threat_intelligence', {}).get('filter', {})
    skip_rfc1918 = filter_config.get('skip_rfc1918', True)
    skip_reserved = filter_config.get('skip_reserved', True)
    max_entries = filter_config.get('max_entries', 10000)
    
    # Initialize fetcher
    fetcher = IOCFetcher(
        skip_rfc1918=skip_rfc1918,
        skip_reserved=skip_reserved,
        max_entries=max_entries
    )
    
    # Fetch from all sources
    sources = config.get('threat_intelligence', {}).get('sources', [])
    ioc_lists = []
    
    for source in sources:
        if not source.get('enabled', True):
            logger.info(f"Skipping disabled source: {source.get('name')}")
            continue
        
        try:
            logger.info(f"Fetching IOCs from: {source.get('name')}")
            iocs = fetcher.fetch_and_parse(source['url'])
            ioc_lists.append(iocs)
            logger.info(f"Fetched {len(iocs)} IOCs from {source.get('name')}")
        except Exception as e:
            logger.error(f"Failed to fetch IOCs from {source.get('name')}: {e}")
            # Continue with other sources
    
    # Merge all lists
    if not ioc_lists:
        logger.warning("No IOCs fetched from any source")
        return []
    
    merged_iocs = merge_ioc_lists(ioc_lists)
    logger.info(f"Total unique IOCs: {len(merged_iocs)}")
    
    return merged_iocs


def update_network_list(client: UniFiAPIClient, config: Dict, iocs: List[str], dry_run: bool = False) -> Optional[Dict]:
    """
    Create or update the threat intelligence network list
    
    Args:
        client: UniFi API client
        config: Configuration dictionary
        iocs: List of IOCs
        dry_run: If True, don't make actual changes
        
    Returns:
        Network group object or None
    """
    logger = logging.getLogger(__name__)
    
    ti_config = config.get('threat_intelligence', {})
    list_name = ti_config.get('network_list_name', 'Threat-Intelligence-Blocklist')
    list_description = ti_config.get('network_list_description', 'Automatically updated threat intelligence IOCs')
    
    # Add timestamp to description
    list_description = f"{list_description} (Updated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')})"
    
    if dry_run:
        logger.info(f"[DRY RUN] Would create/update network list: {list_name} with {len(iocs)} addresses")
        return None
    
    try:
        network_group = client.create_or_update_network_group(
            name=list_name,
            description=list_description,
            addresses=iocs
        )
        logger.info(f"Successfully updated network list: {list_name}")
        return network_group
    except UniFiAPIError as e:
        logger.error(f"Failed to update network list: {e}")
        raise


def create_firewall_rule_config(zone: Dict, network_group_id: str, config: Dict) -> Dict:
    """
    Create firewall rule configuration for a zone
    
    Args:
        zone: Firewall zone object
        network_group_id: ID of the network group to block
        config: Configuration dictionary
        
    Returns:
        Firewall rule configuration
    """
    fw_config = config.get('firewall', {})
    rule_prefix = fw_config.get('rule_prefix', 'Block-TI-')
    rule_action = fw_config.get('rule_action', 'DROP')
    
    zone_name = zone.get('name', 'Unknown')
    zone_id = zone.get('id') or zone.get('_id')
    
    rule_name = f"{rule_prefix}{zone_name}"
    
    # Build firewall rule
    rule = {
        "name": rule_name,
        "action": rule_action,
        "enabled": True,
        "protocol": "all",
        "description": f"Block threat intelligence IOCs for zone: {zone_name}",
        
        # Source: any from the zone
        "sourceZone": zone_id,
        
        # Destination: the threat intelligence network group
        "destinationAddressGroups": [network_group_id],
        
        # Also block incoming traffic from these IPs
        "sourceAddressGroups": [network_group_id],
    }
    
    return rule


def update_firewall_rules(client: UniFiAPIClient, config: Dict, network_group: Dict, dry_run: bool = False) -> None:
    """
    Create or update firewall rules for all zones
    
    Args:
        client: UniFi API client
        config: Configuration dictionary
        network_group: Network group object
        dry_run: If True, don't make actual changes
    """
    logger = logging.getLogger(__name__)
    
    fw_config = config.get('firewall', {})
    auto_create_rules = fw_config.get('auto_create_rules', True)
    managed_zones = fw_config.get('managed_zones', [])
    
    if not auto_create_rules:
        logger.info("Auto-create rules is disabled, skipping firewall rule creation")
        return
    
    # Get network group ID
    network_group_id = network_group.get('id') or network_group.get('_id')
    
    if not network_group_id:
        logger.error("Network group ID not found, cannot create firewall rules")
        return
    
    try:
        # Get all zones
        zones = client.get_firewall_zones()
        
        # Filter to managed zones if specified
        if managed_zones:
            zones = [z for z in zones if z.get('name') in managed_zones]
            logger.info(f"Managing rules for {len(zones)} specified zones")
        else:
            logger.info(f"Managing rules for all {len(zones)} zones")
        
        # Create/update rules for each zone
        for zone in zones:
            zone_name = zone.get('name', 'Unknown')
            
            if dry_run:
                logger.info(f"[DRY RUN] Would create/update firewall rule for zone: {zone_name}")
                continue
            
            try:
                rule_config = create_firewall_rule_config(zone, network_group_id, config)
                client.create_or_update_firewall_rule(rule_config)
                logger.info(f"Successfully updated firewall rule for zone: {zone_name}")
            except UniFiAPIError as e:
                logger.error(f"Failed to update firewall rule for zone {zone_name}: {e}")
                # Continue with other zones
        
    except UniFiAPIError as e:
        logger.error(f"Failed to get firewall zones: {e}")
        raise


def main():
    """Main entry point"""
    parser = argparse.ArgumentParser(
        description='UniFi Threat Intelligence IOC Manager',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s                          # Run with config.yaml
  %(prog)s -c custom_config.yaml   # Run with custom config
  %(prog)s --dry-run                # Test without making changes
  %(prog)s --debug                  # Run with debug logging
        """
    )
    
    parser.add_argument(
        '-c', '--config',
        default='config.yaml',
        help='Path to configuration file (default: config.yaml)'
    )
    
    parser.add_argument(
        '--dry-run',
        action='store_true',
        help='Perform a dry run without making actual changes'
    )
    
    parser.add_argument(
        '--debug',
        action='store_true',
        help='Enable debug logging'
    )
    
    args = parser.parse_args()
    
    try:
        # Load configuration
        config = load_config(args.config)
        
        # Setup logging
        log_level = 'DEBUG' if args.debug else config.get('logging', {}).get('level', 'INFO')
        log_file = config.get('logging', {}).get('log_file')
        setup_logging(log_level, log_file)
        
        logger = logging.getLogger(__name__)
        
        # Check dry run
        dry_run = args.dry_run or config.get('operation', {}).get('dry_run', False)
        if dry_run:
            logger.warning("=== DRY RUN MODE - No changes will be made ===")
        
        logger.info("=" * 60)
        logger.info("UniFi Threat Intelligence IOC Manager")
        logger.info("=" * 60)
        
        # Step 1: Fetch IOCs
        logger.info("Step 1: Fetching threat intelligence IOCs")
        iocs = fetch_all_iocs(config)
        
        if not iocs:
            logger.error("No IOCs fetched, exiting")
            return 1
        
        logger.info(f"Fetched {len(iocs)} IOCs")
        
        # Step 2: Initialize UniFi API client
        logger.info("Step 2: Initializing UniFi API client")
        client = UniFiAPIClient(
            api_key=config['unifi']['api_key'],
            console_id=config['unifi']['console_id'],
            site_id=config['unifi']['site_id'],
            api_base_url=config['unifi'].get('api_base_url', 'api.ui.com')
        )
        
        # Step 3: Update network list
        logger.info("Step 3: Updating threat intelligence network list")
        network_group = update_network_list(client, config, iocs, dry_run)
        
        # Step 4: Update firewall rules
        if not dry_run and network_group:
            logger.info("Step 4: Updating firewall rules")
            update_firewall_rules(client, config, network_group, dry_run)
        elif dry_run:
            logger.info("Step 4: Updating firewall rules (dry run)")
            # Create a mock network group for dry run
            mock_group = {'id': 'mock-id'}
            update_firewall_rules(client, config, mock_group, dry_run)
        
        logger.info("=" * 60)
        logger.info("Completed successfully!")
        logger.info("=" * 60)
        
        return 0
        
    except KeyboardInterrupt:
        print("\nOperation cancelled by user")
        return 130
    except Exception as e:
        logger = logging.getLogger(__name__)
        logger.error(f"Fatal error: {e}", exc_info=True)
        return 1


if __name__ == '__main__':
    sys.exit(main())
