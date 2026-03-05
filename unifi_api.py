"""
UniFi API Client Module
Handles all interactions with the UniFi Network API
"""

import logging
import json
from typing import List, Dict, Optional, Any
import requests
from requests.exceptions import RequestException

logger = logging.getLogger(__name__)


class UniFiAPIError(Exception):
    """Custom exception for UniFi API errors"""
    pass


class UniFiAPIClient:
    """Client for interacting with the UniFi Network API"""
    
    def __init__(self, api_key: str, console_id: str, site_id: str, api_base_url: str = "api.ui.com"):
        """
        Initialize the UniFi API Client
        
        Args:
            api_key: UniFi API key
            console_id: Console ID
            site_id: Site ID (usually "default")
            api_base_url: Base URL for the API
        """
        self.api_key = api_key
        self.console_id = console_id
        self.site_id = site_id
        self.api_base_url = api_base_url
        self.base_url = f"https://{api_base_url}"
        
        self.headers = {
            'Accept': 'application/json',
            'Content-Type': 'application/json',
            'X-API-Key': api_key
        }
        
        logger.info(f"Initialized UniFi API Client for console: {console_id}, site: {site_id}")
    
    def _build_url(self, endpoint: str) -> str:
        """
        Build full API URL
        
        Args:
            endpoint: API endpoint path
            
        Returns:
            Full URL
        """
        # Build the proxy path for integration endpoints
        if '/integration/v1/' in endpoint:
            return f"{self.base_url}/v1/connector/consoles/{self.console_id}/proxy/network{endpoint}"
        else:
            return f"{self.base_url}{endpoint}"
    
    def _make_request(self, method: str, endpoint: str, data: Optional[Dict] = None) -> Dict:
        """
        Make an API request
        
        Args:
            method: HTTP method (GET, POST, PUT, DELETE)
            endpoint: API endpoint
            data: Optional request body
            
        Returns:
            Response data as dictionary
            
        Raises:
            UniFiAPIError: If the request fails
        """
        url = self._build_url(endpoint)
        logger.debug(f"{method} {url}")
        
        try:
            if method == 'GET':
                response = requests.get(url, headers=self.headers, timeout=30)
            elif method == 'POST':
                response = requests.post(url, headers=self.headers, json=data, timeout=30)
            elif method == 'PUT':
                response = requests.put(url, headers=self.headers, json=data, timeout=30)
            elif method == 'DELETE':
                response = requests.delete(url, headers=self.headers, timeout=30)
            else:
                raise ValueError(f"Unsupported HTTP method: {method}")
            
            # Check for errors
            if not response.ok:
                error_msg = f"API request failed: {response.status_code} {response.reason}"
                try:
                    error_detail = response.json()
                    error_msg += f" - {json.dumps(error_detail)}"
                except:
                    error_msg += f" - {response.text}"
                logger.error(error_msg)
                raise UniFiAPIError(error_msg)
            
            # Return JSON response
            if response.content:
                return response.json()
            return {}
            
        except RequestException as e:
            error_msg = f"Request exception: {str(e)}"
            logger.error(error_msg)
            raise UniFiAPIError(error_msg) from e
    
    # Firewall Zones
    
    def get_firewall_zones(self) -> List[Dict]:
        """
        Get all firewall zones
        
        Returns:
            List of firewall zone objects
        """
        logger.info("Fetching firewall zones")
        endpoint = f"/integration/v1/sites/{self.site_id}/firewall/zones"
        response = self._make_request('GET', endpoint)
        
        # The response should contain a list of zones
        zones = response.get('data', []) if isinstance(response, dict) else response
        logger.info(f"Found {len(zones)} firewall zones")
        return zones
    
    def get_firewall_zone(self, zone_id: str) -> Dict:
        """
        Get a specific firewall zone
        
        Args:
            zone_id: Firewall zone ID
            
        Returns:
            Firewall zone object
        """
        logger.debug(f"Fetching firewall zone: {zone_id}")
        endpoint = f"/integration/v1/sites/{self.site_id}/firewall/zones/{zone_id}"
        return self._make_request('GET', endpoint)
    
    # Network Lists (Groups)
    
    def get_network_groups(self) -> List[Dict]:
        """
        Get all network groups (address groups/lists)
        
        Returns:
            List of network group objects
        """
        logger.info("Fetching network groups")
        endpoint = f"/integration/v1/sites/{self.site_id}/firewall/groups/address"
        response = self._make_request('GET', endpoint)
        
        groups = response.get('data', []) if isinstance(response, dict) else response
        logger.info(f"Found {len(groups)} network groups")
        return groups
    
    def get_network_group_by_name(self, name: str) -> Optional[Dict]:
        """
        Get a network group by name
        
        Args:
            name: Name of the network group
            
        Returns:
            Network group object or None if not found
        """
        groups = self.get_network_groups()
        for group in groups:
            if group.get('name') == name:
                logger.info(f"Found existing network group: {name}")
                return group
        logger.info(f"Network group not found: {name}")
        return None
    
    def create_network_group(self, name: str, description: str, addresses: List[str]) -> Dict:
        """
        Create a new network group
        
        Args:
            name: Name of the network group
            description: Description
            addresses: List of IP addresses/subnets in CIDR notation
            
        Returns:
            Created network group object
        """
        logger.info(f"Creating network group: {name} with {len(addresses)} addresses")
        endpoint = f"/integration/v1/sites/{self.site_id}/firewall/groups/address"
        
        data = {
            "name": name,
            "description": description,
            "addresses": addresses
        }
        
        result = self._make_request('POST', endpoint, data)
        logger.info(f"Successfully created network group: {name}")
        return result
    
    def update_network_group(self, group_id: str, name: str, description: str, addresses: List[str]) -> Dict:
        """
        Update an existing network group
        
        Args:
            group_id: ID of the network group
            name: Name of the network group
            description: Description
            addresses: List of IP addresses/subnets in CIDR notation
            
        Returns:
            Updated network group object
        """
        logger.info(f"Updating network group: {name} (ID: {group_id}) with {len(addresses)} addresses")
        endpoint = f"/integration/v1/sites/{self.site_id}/firewall/groups/address/{group_id}"
        
        data = {
            "name": name,
            "description": description,
            "addresses": addresses
        }
        
        result = self._make_request('PUT', endpoint, data)
        logger.info(f"Successfully updated network group: {name}")
        return result
    
    def create_or_update_network_group(self, name: str, description: str, addresses: List[str]) -> Dict:
        """
        Create or update a network group (idempotent operation)
        
        Args:
            name: Name of the network group
            description: Description
            addresses: List of IP addresses/subnets in CIDR notation
            
        Returns:
            Network group object
        """
        existing = self.get_network_group_by_name(name)
        
        if existing:
            group_id = existing.get('id') or existing.get('_id')
            return self.update_network_group(group_id, name, description, addresses)
        else:
            return self.create_network_group(name, description, addresses)
    
    # Firewall Rules
    
    def get_firewall_rules(self) -> List[Dict]:
        """
        Get all firewall rules
        
        Returns:
            List of firewall rule objects
        """
        logger.info("Fetching firewall rules")
        endpoint = f"/integration/v1/sites/{self.site_id}/firewall/rules"
        response = self._make_request('GET', endpoint)
        
        rules = response.get('data', []) if isinstance(response, dict) else response
        logger.info(f"Found {len(rules)} firewall rules")
        return rules
    
    def get_firewall_rule_by_name(self, name: str) -> Optional[Dict]:
        """
        Get a firewall rule by name
        
        Args:
            name: Name of the firewall rule
            
        Returns:
            Firewall rule object or None if not found
        """
        rules = self.get_firewall_rules()
        for rule in rules:
            if rule.get('name') == name:
                logger.info(f"Found existing firewall rule: {name}")
                return rule
        logger.info(f"Firewall rule not found: {name}")
        return None
    
    def create_firewall_rule(self, rule_data: Dict) -> Dict:
        """
        Create a new firewall rule
        
        Args:
            rule_data: Firewall rule configuration
            
        Returns:
            Created firewall rule object
        """
        logger.info(f"Creating firewall rule: {rule_data.get('name')}")
        endpoint = f"/integration/v1/sites/{self.site_id}/firewall/rules"
        
        result = self._make_request('POST', endpoint, rule_data)
        logger.info(f"Successfully created firewall rule: {rule_data.get('name')}")
        return result
    
    def update_firewall_rule(self, rule_id: str, rule_data: Dict) -> Dict:
        """
        Update an existing firewall rule
        
        Args:
            rule_id: ID of the firewall rule
            rule_data: Firewall rule configuration
            
        Returns:
            Updated firewall rule object
        """
        logger.info(f"Updating firewall rule: {rule_data.get('name')} (ID: {rule_id})")
        endpoint = f"/integration/v1/sites/{self.site_id}/firewall/rules/{rule_id}"
        
        result = self._make_request('PUT', endpoint, rule_data)
        logger.info(f"Successfully updated firewall rule: {rule_data.get('name')}")
        return result
    
    def delete_firewall_rule(self, rule_id: str) -> None:
        """
        Delete a firewall rule
        
        Args:
            rule_id: ID of the firewall rule
        """
        logger.info(f"Deleting firewall rule: {rule_id}")
        endpoint = f"/integration/v1/sites/{self.site_id}/firewall/rules/{rule_id}"
        self._make_request('DELETE', endpoint)
        logger.info(f"Successfully deleted firewall rule: {rule_id}")
    
    def create_or_update_firewall_rule(self, rule_data: Dict) -> Dict:
        """
        Create or update a firewall rule (idempotent operation)
        
        Args:
            rule_data: Firewall rule configuration
            
        Returns:
            Firewall rule object
        """
        rule_name = rule_data.get('name')
        existing = self.get_firewall_rule_by_name(rule_name)
        
        if existing:
            rule_id = existing.get('id') or existing.get('_id')
            return self.update_firewall_rule(rule_id, rule_data)
        else:
            return self.create_firewall_rule(rule_data)
