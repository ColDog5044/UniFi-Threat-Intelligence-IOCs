"""
IOC Fetcher Module
Handles fetching and parsing threat intelligence IOC lists
"""

import logging
import re
import ipaddress
from typing import List, Set, Tuple
from urllib.request import urlopen
from urllib.error import URLError, HTTPError

logger = logging.getLogger(__name__)

# RFC 1918 Private Networks
RFC1918_NETWORKS = [
    ipaddress.ip_network('10.0.0.0/8'),
    ipaddress.ip_network('172.16.0.0/12'),
    ipaddress.ip_network('192.168.0.0/16')
]

# Reserved/Special Use Networks
RESERVED_NETWORKS = [
    ipaddress.ip_network('0.0.0.0/8'),      # "This" Network
    ipaddress.ip_network('127.0.0.0/8'),    # Loopback
    ipaddress.ip_network('169.254.0.0/16'), # Link Local
    ipaddress.ip_network('224.0.0.0/4'),    # Multicast
    ipaddress.ip_network('240.0.0.0/4'),    # Reserved
    ipaddress.ip_network('255.255.255.255/32') # Broadcast
]


class IOCFetcher:
    """Fetches and parses threat intelligence IOC lists"""
    
    def __init__(self, skip_rfc1918: bool = True, skip_reserved: bool = True, max_entries: int = 10000):
        """
        Initialize the IOC Fetcher
        
        Args:
            skip_rfc1918: Skip RFC 1918 private networks
            skip_reserved: Skip reserved/special use networks
            max_entries: Maximum number of entries to process
        """
        self.skip_rfc1918 = skip_rfc1918
        self.skip_reserved = skip_reserved
        self.max_entries = max_entries
        
    def fetch_ioc_list(self, url: str) -> str:
        """
        Fetch IOC list from a URL
        
        Args:
            url: URL to fetch the IOC list from
            
        Returns:
            Raw text content of the IOC list
            
        Raises:
            URLError: If there's an error fetching the URL
        """
        logger.info(f"Fetching IOC list from: {url}")
        
        try:
            with urlopen(url, timeout=30) as response:
                content = response.read().decode('utf-8')
                logger.info(f"Successfully fetched {len(content)} bytes")
                return content
        except HTTPError as e:
            logger.error(f"HTTP Error fetching {url}: {e.code} {e.reason}")
            raise
        except URLError as e:
            logger.error(f"URL Error fetching {url}: {e.reason}")
            raise
        except Exception as e:
            logger.error(f"Unexpected error fetching {url}: {str(e)}")
            raise
    
    def parse_ioc_list(self, content: str) -> List[str]:
        """
        Parse IOC list content and extract valid IP addresses/subnets
        
        Args:
            content: Raw content of the IOC list
            
        Returns:
            List of valid IP addresses/subnets in CIDR notation
        """
        logger.info("Parsing IOC list content")
        
        iocs = []
        lines_processed = 0
        lines_skipped_comment = 0
        lines_skipped_filter = 0
        lines_invalid = 0
        
        for line in content.splitlines():
            lines_processed += 1
            
            # Skip comments and empty lines
            line = line.strip()
            if not line or line.startswith('#'):
                lines_skipped_comment += 1
                continue
            
            # Try to parse as IP network
            try:
                network = ipaddress.ip_network(line, strict=False)
                
                # Apply filters
                if self._should_filter_network(network):
                    lines_skipped_filter += 1
                    logger.debug(f"Filtered network: {line}")
                    continue
                
                # Add to list if we haven't hit the max
                if len(iocs) < self.max_entries:
                    iocs.append(str(network))
                else:
                    logger.warning(f"Reached maximum entries limit ({self.max_entries}), stopping")
                    break
                    
            except ValueError as e:
                lines_invalid += 1
                logger.debug(f"Invalid network format: {line} - {str(e)}")
                continue
        
        logger.info(f"Parsing complete: {lines_processed} lines processed, "
                   f"{len(iocs)} valid IOCs extracted, "
                   f"{lines_skipped_comment} comments skipped, "
                   f"{lines_skipped_filter} filtered, "
                   f"{lines_invalid} invalid")
        
        return iocs
    
    def _should_filter_network(self, network: ipaddress.IPv4Network) -> bool:
        """
        Check if a network should be filtered based on configuration
        
        Args:
            network: IPv4Network object to check
            
        Returns:
            True if the network should be filtered (skipped)
        """
        # Check RFC 1918
        if self.skip_rfc1918:
            for private_net in RFC1918_NETWORKS:
                if network.overlaps(private_net):
                    return True
        
        # Check reserved networks
        if self.skip_reserved:
            for reserved_net in RESERVED_NETWORKS:
                if network.overlaps(reserved_net):
                    return True
        
        return False
    
    def fetch_and_parse(self, url: str) -> List[str]:
        """
        Fetch and parse an IOC list in one operation
        
        Args:
            url: URL to fetch the IOC list from
            
        Returns:
            List of valid IP addresses/subnets in CIDR notation
        """
        content = self.fetch_ioc_list(url)
        return self.parse_ioc_list(content)


def merge_ioc_lists(ioc_lists: List[List[str]]) -> List[str]:
    """
    Merge multiple IOC lists, removing duplicates
    
    Args:
        ioc_lists: List of IOC lists to merge
        
    Returns:
        Merged list with duplicates removed
    """
    merged = set()
    for ioc_list in ioc_lists:
        merged.update(ioc_list)
    
    result = sorted(list(merged))
    logger.info(f"Merged {len(ioc_lists)} lists into {len(result)} unique entries")
    
    return result
