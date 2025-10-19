#!/usr/bin/env python3
"""
Enhanced USB Detector - Advanced USB Device Monitoring and Management
Features: Real-time monitoring, device profiling, security analysis, and automated response
"""

import os
import platform
import subprocess
import threading
import time
import json
import logging
import hashlib
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Tuple, Set
from pathlib import Path
import psutil
import sqlite3
from enum import Enum
import re

# Configure logging
logger = logging.getLogger(__name__)

class USBDeviceType(Enum):
    UNKNOWN = "unknown"
    FLASH_DRIVE = "flash_drive"
    EXTERNAL_HDD = "external_hdd"
    SD_CARD = "sd_card"
    PHONE = "phone"
    CAMERA = "camera"
    PRINTER = "printer"
    KEYBOARD = "keyboard"
    MOUSE = "mouse"

class USBDeviceStatus(Enum):
    CONNECTED = "connected"
    DISCONNECTED = "disconnected"
    SUSPICIOUS = "suspicious"
    BLOCKED = "blocked"
    QUARANTINED = "quarantined"

class AdvancedUSBDetector:
    """
    Advanced USB device detection and monitoring system with security features
    """
    
    def __init__(self):
        self.connected_devices = {}
        self.device_history = {}
        self.suspicious_devices = set()
        self.blocked_devices = set()
        self.monitoring_active = False
        self.monitor_thread = None
        self.last_scan_time = None
        
        # Security settings
        self.auto_block_suspicious = True
        self.scan_on_insert = True
        self.log_all_connections = True
        self.max_history_size = 1000
        
        # Device database
        self.known_devices = {}
        self.device_profiles = {}
        
        # Initialize components
        self._initialize_database()
        self._load_known_devices()
        self._load_security_rules()
        
        # Statistics
        self.stats = {
            'total_devices_detected': 0,
            'suspicious_devices_blocked': 0,
            'auto_scans_performed': 0,
            'devices_quarantined': 0
        }
        
        logger.info("Advanced USB Detector initialized")

    def _initialize_database(self):
        """Initialize SQLite database for device tracking"""
        try:
            self.db_conn = sqlite3.connect('data/usb_devices.db', check_same_thread=False)
            cursor = self.db_conn.cursor()
            
            # Create devices table
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS usb_devices (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    vendor_id TEXT,
                    product_id TEXT,
                    serial_number TEXT,
                    device_name TEXT,
                    device_type TEXT,
                    first_seen DATETIME,
                    last_seen DATETIME,
                    connection_count INTEGER DEFAULT 0,
                    total_connection_time INTEGER DEFAULT 0,
                    status TEXT DEFAULT 'unknown',
                    risk_level TEXT DEFAULT 'low',
                    is_trusted BOOLEAN DEFAULT FALSE,
                    notes TEXT
                )
            ''')
            
            # Create connection history table
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS connection_history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    device_id INTEGER,
                    connect_time DATETIME,
                    disconnect_time DATETIME,
                    duration INTEGER,
                    host_computer TEXT,
                    user_account TEXT,
                    files_accessed INTEGER DEFAULT 0,
                    security_incidents INTEGER DEFAULT 0,
                    FOREIGN KEY (device_id) REFERENCES usb_devices (id)
                )
            ''')
            
            # Create security events table
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS security_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    device_id INTEGER,
                    event_type TEXT,
                    severity TEXT,
                    description TEXT,
                    timestamp DATETIME,
                    action_taken TEXT,
                    resolved BOOLEAN DEFAULT FALSE,
                    FOREIGN KEY (device_id) REFERENCES usb_devices (id)
                )
            ''')
            
            self.db_conn.commit()
            logger.info("USB device database initialized successfully")
            
        except Exception as e:
            logger.error(f"Error initializing database: {e}")

    def _load_known_devices(self):
        """Load known device profiles and signatures"""
        try:
            # Load from database
            cursor = self.db_conn.cursor()
            cursor.execute('SELECT * FROM usb_devices WHERE is_trusted = 1')
            trusted_devices = cursor.fetchall()
            
            for device in trusted_devices:
                device_id = device[0]
                vendor_id = device[1]
                product_id = device[2]
                serial_number = device[3]
                
                key = f"{vendor_id}:{product_id}:{serial_number}"
                self.known_devices[key] = {
                    'id': device_id,
                    'name': device[4],
                    'type': device[5],
                    'is_trusted': True,
                    'risk_level': device[11]
                }
            
            # Load device profiles from file
            profiles_file = 'data/device_profiles.json'
            if os.path.exists(profiles_file):
                with open(profiles_file, 'r') as f:
                    self.device_profiles = json.load(f)
            
            logger.info(f"Loaded {len(self.known_devices)} known devices and {len(self.device_profiles)} device profiles")
            
        except Exception as e:
            logger.error(f"Error loading known devices: {e}")

    def _load_security_rules(self):
        """Load security rules and threat signatures"""
        self.security_rules = {
            'suspicious_vendors': [
                'ffff', '0000', 'aaaa', 'bad1', 'hack'
            ],
            'suspicious_product_names': [
                'virus', 'malware', 'trojan', 'keylogger', 'spy'
            ],
            'suspicious_serial_patterns': [
                r'0000000000', r'1234567890', r'aaaaaaaaaa', r'deadbeef'
            ],
            'autorun_threats': [
                'autorun.inf', 'desktop.ini', 'thumbs.db'
            ]
        }
        
        # Load additional rules from file
        rules_file = 'data/usb_security_rules.json'
        if os.path.exists(rules_file):
            try:
                with open(rules_file, 'r') as f:
                    additional_rules = json.load(f)
                    self.security_rules.update(additional_rules)
            except Exception as e:
                logger.error(f"Error loading security rules: {e}")

    def start_monitoring(self):
        """Start continuous USB device monitoring"""
        if self.monitoring_active:
            logger.warning("USB monitoring is already active")
            return
        
        self.monitoring_active = True
        self.monitor_thread = threading.Thread(target=self._monitoring_loop, daemon=True)
        self.monitor_thread.start()
        logger.info("USB device monitoring started")

    def stop_monitoring(self):
        """Stop USB device monitoring"""
        self.monitoring_active = False
        if self.monitor_thread:
            self.monitor_thread.join(timeout=5)
        logger.info("USB device monitoring stopped")

    def _monitoring_loop(self):
        """Main monitoring loop for USB device detection"""
        logger.info("Starting USB monitoring loop")
        last_scan = datetime.now()
        
        while self.monitoring_active:
            try:
                current_time = datetime.now()
                
                # Scan for devices every 2 seconds
                if (current_time - last_scan).total_seconds() >= 2:
                    self._scan_devices()
                    last_scan = current_time
                
                # Clean up old data every minute
                if (current_time - getattr(self, '_last_cleanup', current_time)).total_seconds() >= 60:
                    self._cleanup_old_data()
                    self._last_cleanup = current_time
                
                time.sleep(1)
                
            except Exception as e:
                logger.error(f"Error in monitoring loop: {e}")
                time.sleep(5)  # Wait longer on error

    def _scan_devices(self):
        """Scan for connected USB devices"""
        current_devices = self._get_connected_devices()
        previous_devices = set(self.connected_devices.keys())
        current_device_set = set(current_devices.keys())
        
        # Detect new connections
        new_devices = current_device_set - previous_devices
        for device_id in new_devices:
            self._handle_device_connection(device_id, current_devices[device_id])
        
        # Detect disconnections
        removed_devices = previous_devices - current_device_set
        for device_id in removed_devices:
            self._handle_device_disconnection(device_id)
        
        # Update current devices
        self.connected_devices = current_devices

    def _get_connected_devices(self) -> Dict[str, Dict]:
        """Get currently connected USB devices with detailed information"""
        devices = {}
        
        try:
            if platform.system() == "Windows":
                devices.update(self._get_windows_usb_devices())
            elif platform.system() == "Linux":
                devices.update(self._get_linux_usb_devices())
            elif platform.system() == "Darwin":  # macOS
                devices.update(self._get_macos_usb_devices())
            else:
                logger.warning(f"Unsupported platform: {platform.system()}")
                
        except Exception as e:
            logger.error(f"Error getting connected devices: {e}")
        
        return devices

    def _get_windows_usb_devices(self) -> Dict[str, Dict]:
        """Get USB devices on Windows systems"""
        devices = {}
        
        try:
            # Method 1: Using WMI (more reliable)
            try:
                import wmi
                c = wmi.WMI()
                
                for item in c.Win32_USBHub():
                    device_id = f"{item.PNPDeviceID}"
                    if 'USB' in device_id.upper():
                        device_info = {
                            'device_id': device_id,
                            'name': item.Name or 'Unknown Device',
                            'description': item.Description or '',
                            'status': 'OK',
                            'vendor_id': self._extract_vendor_id(device_id),
                            'product_id': self._extract_product_id(device_id),
                            'serial_number': self._extract_serial_number(device_id),
                            'connection_type': 'USB',
                            'driver_version': item.DriverVersion if hasattr(item, 'DriverVersion') else '',
                            'first_connection': datetime.now().isoformat()
                        }
                        devices[device_id] = device_info
            except ImportError:
                logger.warning("WMI not available, using alternative method")
            
            # Method 2: Using PowerShell as fallback
            try:
                ps_command = '''
                Get-WmiObject -Class Win32_USBHub | Select-Object Name, DeviceID, Status | ConvertTo-Json
                '''
                result = subprocess.run([
                    'powershell', '-Command', ps_command
                ], capture_output=True, text=True, timeout=10)
                
                if result.returncode == 0 and result.stdout.strip():
                    ps_devices = json.loads(result.stdout)
                    if not isinstance(ps_devices, list):
                        ps_devices = [ps_devices]
                    
                    for device in ps_devices:
                        device_id = device.get('DeviceID', '')
                        if device_id not in devices and 'USB' in device_id.upper():
                            devices[device_id] = {
                                'device_id': device_id,
                                'name': device.get('Name', 'Unknown Device'),
                                'status': device.get('Status', 'Unknown'),
                                'vendor_id': self._extract_vendor_id(device_id),
                                'product_id': self._extract_product_id(device_id),
                                'serial_number': self._extract_serial_number(device_id),
                                'connection_type': 'USB',
                                'first_connection': datetime.now().isoformat()
                            }
            except Exception as e:
                logger.warning(f"PowerShell method failed: {e}")
            
            # Method 3: Check drive letters for USB storage
            drives = psutil.disk_partitions()
            for drive in drives:
                if 'removable' in drive.opts or 'USB' in drive.device.upper():
                    device_id = f"STORAGE_{drive.device}"
                    if device_id not in devices:
                        devices[device_id] = {
                            'device_id': device_id,
                            'name': f"USB Storage ({drive.device})",
                            'description': f"Removable disk at {drive.device}",
                            'mount_point': drive.mountpoint,
                            'file_system': drive.fstype,
                            'connection_type': 'USB_STORAGE',
                            'first_connection': datetime.now().isoformat()
                        }
                        
        except Exception as e:
            logger.error(f"Error getting Windows USB devices: {e}")
        
        return devices

    def _get_linux_usb_devices(self) -> Dict[str, Dict]:
        """Get USB devices on Linux systems"""
        devices = {}
        
        try:
            # Method 1: Using lsusb command
            result = subprocess.run(['lsusb'], capture_output=True, text=True, timeout=5)
            if result.returncode == 0:
                for line in result.stdout.split('\n'):
                    if line.strip():
                        # Parse lsusb output: Bus 001 Device 002: ID 1234:5678 Vendor Product
                        parts = line.split()
                        if len(parts) >= 6:
                            bus = parts[1]
                            device_num = parts[3][:-1]  # Remove trailing colon
                            vendor_product = parts[5]
                            
                            if ':' in vendor_product:
                                vendor_id, product_id = vendor_product.split(':')
                                device_name = ' '.join(parts[6:]) if len(parts) > 6 else 'Unknown Device'
                                
                                device_id = f"{bus}:{device_num}:{vendor_id}:{product_id}"
                                devices[device_id] = {
                                    'device_id': device_id,
                                    'name': device_name,
                                    'vendor_id': vendor_id,
                                    'product_id': product_id,
                                    'bus': bus,
                                    'device_number': device_num,
                                    'connection_type': 'USB',
                                    'first_connection': datetime.now().isoformat()
                                }
            
            # Method 2: Check /sys/bus/usb/devices
            sys_usb_path = '/sys/bus/usb/devices'
            if os.path.exists(sys_usb_path):
                for device_dir in os.listdir(sys_usb_path):
                    if device_dir.startswith('usb'):
                        device_path = os.path.join(sys_usb_path, device_dir)
                        if os.path.isdir(device_path):
                            device_id = f"SYS_{device_dir}"
                            if device_id not in devices:
                                # Try to read device information
                                vendor_id = self._read_sys_file(device_path, 'idVendor')
                                product_id = self._read_sys_file(device_path, 'idProduct')
                                product_name = self._read_sys_file(device_path, 'product')
                                
                                devices[device_id] = {
                                    'device_id': device_id,
                                    'name': product_name or 'Unknown USB Device',
                                    'vendor_id': vendor_id,
                                    'product_id': product_id,
                                    'sys_path': device_path,
                                    'connection_type': 'USB',
                                    'first_connection': datetime.now().isoformat()
                                }
            
            # Method 3: Check mounted removable drives
            drives = psutil.disk_partitions()
            for drive in drives:
                if any(keyword in drive.opts for keyword in ['removable', 'usb']):
                    device_id = f"MOUNT_{drive.device}"
                    if device_id not in devices:
                        devices[device_id] = {
                            'device_id': device_id,
                            'name': f"USB Storage ({drive.device})",
                            'description': f"Removable storage at {drive.mountpoint}",
                            'mount_point': drive.mountpoint,
                            'file_system': drive.fstype,
                            'connection_type': 'USB_STORAGE',
                            'first_connection': datetime.now().isoformat()
                        }
                        
        except Exception as e:
            logger.error(f"Error getting Linux USB devices: {e}")
        
        return devices

    def _get_macos_usb_devices(self) -> Dict[str, Dict]:
        """Get USB devices on macOS systems"""
        devices = {}
        
        try:
            # Method 1: Using system_profiler
            result = subprocess.run([
                'system_profiler', 'SPUSBDataType', '-json'
            ], capture_output=True, text=True, timeout=10)
            
            if result.returncode == 0 and result.stdout.strip():
                usb_data = json.loads(result.stdout)
                if 'SPUSBDataType' in usb_data:
                    self._parse_macos_usb_data(usb_data['SPUSBDataType'], devices)
            
            # Method 2: Check mounted volumes
            drives = psutil.disk_partitions()
            for drive in drives:
                if any(keyword in drive.opts for keyword in ['removable', 'external']):
                    device_id = f"VOLUME_{drive.device}"
                    if device_id not in devices:
                        devices[device_id] = {
                            'device_id': device_id,
                            'name': f"External Storage ({drive.device})",
                            'mount_point': drive.mountpoint,
                            'file_system': drive.fstype,
                            'connection_type': 'USB_STORAGE',
                            'first_connection': datetime.now().isoformat()
                        }
                        
        except Exception as e:
            logger.error(f"Error getting macOS USB devices: {e}")
        
        return devices

    def _parse_macos_usb_data(self, usb_data: List, devices: Dict):
        """Parse macOS system_profiler USB data"""
        for item in usb_data:
            if '_items' in item:
                for device in item['_items']:
                    device_id = f"MACOS_{device.get('product_id', '')}_{device.get('vendor_id', '')}"
                    
                    devices[device_id] = {
                        'device_id': device_id,
                        'name': device.get('_name', 'Unknown Device'),
                        'vendor_id': device.get('vendor_id', ''),
                        'product_id': device.get('product_id', ''),
                        'serial_number': device.get('serial_num', ''),
                        'manufacturer': device.get('manufacturer', ''),
                        'version': device.get('version', ''),
                        'connection_type': 'USB',
                        'first_connection': datetime.now().isoformat()
                    }
            
            # Recursively parse nested items
            if '_items' in item:
                self._parse_macos_usb_data(item['_items'], devices)

    def _read_sys_file(self, base_path: str, filename: str) -> str:
        """Read a file from sysfs"""
        try:
            file_path = os.path.join(base_path, filename)
            if os.path.exists(file_path):
                with open(file_path, 'r') as f:
                    return f.read().strip()
        except:
            pass
        return ''

    def _extract_vendor_id(self, device_id: str) -> str:
        """Extract vendor ID from device ID string"""
        try:
            # Common patterns in device IDs
            patterns = [
                r'VID_([0-9A-Fa-f]{4})',
                r'VendorID_([0-9A-Fa-f]+)',
                r'v([0-9A-Fa-f]{4})'
            ]
            
            for pattern in patterns:
                match = re.search(pattern, device_id, re.IGNORECASE)
                if match:
                    return match.group(1).upper()
        except:
            pass
        return ''

    def _extract_product_id(self, device_id: str) -> str:
        """Extract product ID from device ID string"""
        try:
            patterns = [
                r'PID_([0-9A-Fa-f]{4})',
                r'ProductID_([0-9A-Fa-f]+)',
                r'p([0-9A-Fa-f]{4})'
            ]
            
            for pattern in patterns:
                match = re.search(pattern, device_id, re.IGNORECASE)
                if match:
                    return match.group(1).upper()
        except:
            pass
        return ''

    def _extract_serial_number(self, device_id: str) -> str:
        """Extract serial number from device ID string"""
        try:
            patterns = [
                r'Serial_([0-9A-Za-z]+)',
                r'SN_([0-9A-Za-z]+)',
                r'#([0-9A-Za-z]+)$'
            ]
            
            for pattern in patterns:
                match = re.search(pattern, device_id)
                if match:
                    return match.group(1)
        except:
            pass
        return ''

    def _handle_device_connection(self, device_id: str, device_info: Dict):
        """Handle new USB device connection"""
        try:
            logger.info(f"USB device connected: {device_info.get('name', 'Unknown')}")
            
            # Analyze device for security risks
            security_analysis = self._analyze_device_security(device_info)
            device_info['security_analysis'] = security_analysis
            device_info['connection_time'] = datetime.now().isoformat()
            
            # Update device history
            self._update_device_history(device_id, device_info, 'connected')
            
            # Log security event if suspicious
            if security_analysis['risk_level'] in ['high', 'critical']:
                self._log_security_event(
                    device_id, 
                    'SUSPICIOUS_DEVICE_CONNECTED',
                    security_analysis['risk_level'],
                    f"Suspicious USB device connected: {security_analysis['risk_reasons']}",
                    device_info
                )
                
                # Auto-block if enabled
                if self.auto_block_suspicious and security_analysis['risk_level'] == 'critical':
                    self._block_device(device_id, "Auto-blocked suspicious device")
            
            # Auto-scan if enabled
            if self.scan_on_insert and device_info.get('mount_point'):
                self._auto_scan_device(device_info['mount_point'])
            
            # Update statistics
            self.stats['total_devices_detected'] += 1
            
            # Notify connected clients (if WebSocket implementation exists)
            self._notify_device_connection(device_info)
            
        except Exception as e:
            logger.error(f"Error handling device connection: {e}")

    def _handle_device_disconnection(self, device_id: str):
        """Handle USB device disconnection"""
        try:
            device_info = self.connected_devices.get(device_id, {})
            device_name = device_info.get('name', 'Unknown Device')
            
            logger.info(f"USB device disconnected: {device_name}")
            
            # Calculate connection duration
            connection_time = device_info.get('connection_time')
            if connection_time:
                try:
                    connect_dt = datetime.fromisoformat(connection_time)
                    duration = (datetime.now() - connect_dt).total_seconds()
                    device_info['connection_duration'] = duration
                except:
                    device_info['connection_duration'] = 0
            
            # Update device history
            self._update_device_history(device_id, device_info, 'disconnected')
            
            # Update database
            self._update_device_database(device_id, device_info)
            
            # Notify disconnection
            self._notify_device_disconnection(device_info)
            
        except Exception as e:
            logger.error(f"Error handling device disconnection: {e}")

    def _analyze_device_security(self, device_info: Dict) -> Dict:
        """Analyze USB device for security risks"""
        risk_level = 'low'
        risk_reasons = []
        warnings = []
        
        try:
            vendor_id = device_info.get('vendor_id', '').lower()
            product_id = device_info.get('product_id', '').lower()
            device_name = device_info.get('name', '').lower()
            serial_number = device_info.get('serial_number', '').lower()
            
            # Check for suspicious vendors
            if vendor_id in [v.lower() for v in self.security_rules['suspicious_vendors']]:
                risk_level = 'high'
                risk_reasons.append(f"Suspicious vendor ID: {vendor_id}")
            
            # Check for suspicious product names
            for suspicious_name in self.security_rules['suspicious_product_names']:
                if suspicious_name in device_name:
                    risk_level = 'high'
                    risk_reasons.append(f"Suspicious product name: {suspicious_name}")
            
            # Check for suspicious serial patterns
            for pattern in self.security_rules['suspicious_serial_patterns']:
                if re.search(pattern, serial_number, re.IGNORECASE):
                    risk_level = 'medium'
                    risk_reasons.append(f"Suspicious serial number pattern: {pattern}")
            
            # Check if device is known and trusted
            device_key = f"{vendor_id}:{product_id}:{serial_number}"
            if device_key in self.known_devices:
                known_device = self.known_devices[device_key]
                if known_device['is_trusted']:
                    risk_level = 'low'
                    risk_reasons.append("Device is trusted")
                else:
                    risk_level = known_device.get('risk_level', 'medium')
                    risk_reasons.append(f"Known device with risk level: {risk_level}")
            else:
                # Unknown device
                risk_level = 'medium'
                risk_reasons.append("Unknown device")
            
            # Check for mass storage devices with specific characteristics
            if device_info.get('connection_type') == 'USB_STORAGE':
                # Additional checks for storage devices
                mount_point = device_info.get('mount_point')
                if mount_point:
                    # Check for autorun files
                    autorun_files = self._check_autorun_files(mount_point)
                    if autorun_files:
                        risk_level = 'high'
                        risk_reasons.append(f"Autorun files detected: {autorun_files}")
                
                # Check device size (very small or very large might be suspicious)
                device_size = self._get_device_size(mount_point)
                if device_size:
                    if device_size < 1024 * 1024:  # Less than 1MB
                        risk_level = 'high'
                        risk_reasons.append("Suspiciously small storage device")
                    elif device_size > 500 * 1024 * 1024 * 1024:  # More than 500GB
                        warnings.append("Unusually large USB storage device")
            
            # Check connection history
            connection_history = self._get_device_connection_history(device_key)
            if connection_history:
                if len(connection_history) > 10:  # Frequently connected
                    risk_level = max(risk_level, 'medium')
                    risk_reasons.append("Frequently connected device")
            
            # Ensure risk level is at least medium for unknown devices
            if risk_level == 'low' and device_key not in self.known_devices:
                risk_level = 'medium'
                risk_reasons.append("Unknown device with low initial risk")
                
        except Exception as e:
            logger.error(f"Error analyzing device security: {e}")
            risk_level = 'medium'
            risk_reasons.append(f"Security analysis error: {str(e)}")
        
        return {
            'risk_level': risk_level,
            'risk_reasons': risk_reasons,
            'warnings': warnings,
            'timestamp': datetime.now().isoformat()
        }

    def _check_autorun_files(self, mount_point: str) -> List[str]:
        """Check for suspicious autorun files"""
        suspicious_files = []
        try:
            if os.path.exists(mount_point):
                for root, dirs, files in os.walk(mount_point):
                    for file in files:
                        if file.lower() in self.security_rules['autorun_threats']:
                            suspicious_files.append(os.path.join(root, file))
                    break  # Only check root directory
        except Exception as e:
            logger.warning(f"Error checking autorun files: {e}")
        
        return suspicious_files

    def _get_device_size(self, mount_point: str) -> Optional[int]:
        """Get storage device size"""
        try:
            if mount_point and os.path.exists(mount_point):
                return psutil.disk_usage(mount_point).total
        except:
            pass
        return None

    def _get_device_connection_history(self, device_key: str) -> List[Dict]:
        """Get device connection history from database"""
        try:
            cursor = self.db_conn.cursor()
            cursor.execute('''
                SELECT connect_time, disconnect_time, duration, host_computer 
                FROM connection_history 
                WHERE device_id IN (
                    SELECT id FROM usb_devices 
                    WHERE vendor_id || ':' || product_id || ':' || serial_number = ?
                )
                ORDER BY connect_time DESC
                LIMIT 50
            ''', (device_key,))
            
            return cursor.fetchall()
        except Exception as e:
            logger.error(f"Error getting connection history: {e}")
            return []

    def _auto_scan_device(self, mount_point: str):
        """Automatically scan USB device for threats"""
        try:
            logger.info(f"Starting auto-scan for device at {mount_point}")
            
            # Import scanner here to avoid circular imports
            from backend.scanner import AdvancedFileScanner
            scanner = AdvancedFileScanner()
            
            # Perform quick scan
            scan_results = scanner.scan_directory(mount_point, max_files=100)
            
            # Log scan results
            if scan_results.get('infected_files', 0) > 0:
                self._log_security_event(
                    'AUTO_SCAN',
                    'THREATS_DETECTED',
                    'high',
                    f"Auto-scan detected {scan_results['infected_files']} threats on USB device",
                    {'mount_point': mount_point, 'scan_results': scan_results}
                )
            
            self.stats['auto_scans_performed'] += 1
            
        except Exception as e:
            logger.error(f"Error during auto-scan: {e}")

    def _update_device_history(self, device_id: str, device_info: Dict, event: str):
        """Update device connection history"""
        try:
            if device_id not in self.device_history:
                self.device_history[device_id] = []
            
            history_entry = {
                'timestamp': datetime.now().isoformat(),
                'event': event,
                'device_info': device_info,
                'security_analysis': device_info.get('security_analysis', {})
            }
            
            self.device_history[device_id].append(history_entry)
            
            # Keep history size manageable
            if len(self.device_history[device_id]) > self.max_history_size:
                self.device_history[device_id] = self.device_history[device_id][-self.max_history_size:]
                
        except Exception as e:
            logger.error(f"Error updating device history: {e}")

    def _update_device_database(self, device_id: str, device_info: Dict):
        """Update device information in database"""
        try:
            cursor = self.db_conn.cursor()
            
            vendor_id = device_info.get('vendor_id', '')
            product_id = device_info.get('product_id', '')
            serial_number = device_info.get('serial_number', '')
            device_name = device_info.get('name', 'Unknown Device')
            device_type = self._classify_device_type(device_info)
            
            # Check if device exists
            cursor.execute('''
                SELECT id FROM usb_devices 
                WHERE vendor_id = ? AND product_id = ? AND serial_number = ?
            ''', (vendor_id, product_id, serial_number))
            
            existing_device = cursor.fetchone()
            
            if existing_device:
                # Update existing device
                device_id_db = existing_device[0]
                cursor.execute('''
                    UPDATE usb_devices 
                    SET last_seen = ?, connection_count = connection_count + 1,
                        total_connection_time = total_connection_time + ?
                    WHERE id = ?
                ''', (datetime.now().isoformat(), 
                      device_info.get('connection_duration', 0), 
                      device_id_db))
            else:
                # Insert new device
                cursor.execute('''
                    INSERT INTO usb_devices 
                    (vendor_id, product_id, serial_number, device_name, device_type, first_seen, last_seen, connection_count)
                    VALUES (?, ?, ?, ?, ?, ?, ?, 1)
                ''', (vendor_id, product_id, serial_number, device_name, device_type,
                      datetime.now().isoformat(), datetime.now().isoformat()))
                
                device_id_db = cursor.lastrowid
            
            # Add connection history
            cursor.execute('''
                INSERT INTO connection_history 
                (device_id, connect_time, disconnect_time, duration, host_computer, user_account)
                VALUES (?, ?, ?, ?, ?, ?)
            ''', (device_id_db,
                  device_info.get('connection_time'),
                  datetime.now().isoformat(),
                  device_info.get('connection_duration', 0),
                  platform.node(),
                  os.getlogin() if hasattr(os, 'getlogin') else 'unknown'))
            
            self.db_conn.commit()
            
        except Exception as e:
            logger.error(f"Error updating device database: {e}")
            self.db_conn.rollback()

    def _classify_device_type(self, device_info: Dict) -> str:
        """Classify USB device type based on characteristics"""
        device_name = device_info.get('name', '').lower()
        connection_type = device_info.get('connection_type', '')
        
        if 'storage' in device_name or connection_type == 'USB_STORAGE':
            if 'flash' in device_name or 'pen' in device_name or 'thumb' in device_name:
                return USBDeviceType.FLASH_DRIVE.value
            elif 'hard' in device_name or 'hdd' in device_name:
                return USBDeviceType.EXTERNAL_HDD.value
            elif 'sd' in device_name or 'card' in device_name:
                return USBDeviceType.SD_CARD.value
            else:
                return USBDeviceType.FLASH_DRIVE.value
        elif 'phone' in device_name or 'android' in device_name or 'iphone' in device_name:
            return USBDeviceType.PHONE.value
        elif 'camera' in device_name:
            return USBDeviceType.CAMERA.value
        elif 'printer' in device_name:
            return USBDeviceType.PRINTER.value
        elif 'keyboard' in device_name:
            return USBDeviceType.KEYBOARD.value
        elif 'mouse' in device_name:
            return USBDeviceType.MOUSE.value
        else:
            return USBDeviceType.UNKNOWN.value

    def _log_security_event(self, device_id: str, event_type: str, severity: str, 
                          description: str, additional_data: Dict = None):
        """Log security event to database"""
        try:
            cursor = self.db_conn.cursor()
            
            cursor.execute('''
                INSERT INTO security_events 
                (device_id, event_type, severity, description, timestamp, additional_data)
                VALUES (?, ?, ?, ?, ?, ?)
            ''', (device_id, event_type, severity, description, 
                  datetime.now().isoformat(), 
                  json.dumps(additional_data) if additional_data else None))
            
            self.db_conn.commit()
            logger.warning(f"Security event logged: {event_type} - {description}")
            
        except Exception as e:
            logger.error(f"Error logging security event: {e}")

    def _block_device(self, device_id: str, reason: str):
        """Block a USB device from being accessed"""
        try:
            logger.warning(f"Blocking USB device {device_id}: {reason}")
            
            # Add to blocked devices list
            self.blocked_devices.add(device_id)
            
            # Log security event
            self._log_security_event(
                device_id,
                'DEVICE_BLOCKED',
                'high',
                f"USB device blocked: {reason}",
                {'block_reason': reason}
            )
            
            # Update statistics
            self.stats['suspicious_devices_blocked'] += 1
            
            # TODO: Implement actual device blocking based on OS
            # This would involve OS-specific commands to disable the device
            
        except Exception as e:
            logger.error(f"Error blocking device: {e}")

    def _notify_device_connection(self, device_info: Dict):
        """Notify about device connection (for WebSocket implementation)"""
        # This would be implemented with WebSocket notifications
        # For now, we'll just log it
        logger.info(f"Device connection notification: {device_info.get('name')}")

    def _notify_device_disconnection(self, device_info: Dict):
        """Notify about device disconnection"""
        logger.info(f"Device disconnection notification: {device_info.get('name')}")

    def _cleanup_old_data(self):
        """Clean up old data from memory and database"""
        try:
            # Clean up old history entries
            cutoff_time = datetime.now() - timedelta(hours=24)
            for device_id in list(self.device_history.keys()):
                self.device_history[device_id] = [
                    entry for entry in self.device_history[device_id]
                    if datetime.fromisoformat(entry['timestamp']) > cutoff_time
                ]
                
                # Remove empty history
                if not self.device_history[device_id]:
                    del self.device_history[device_id]
            
            # Clean up old database entries (keep only last 30 days)
            cursor = self.db_conn.cursor()
            cursor.execute('''
                DELETE FROM connection_history 
                WHERE connect_time < datetime('now', '-30 days')
            ''')
            cursor.execute('''
                DELETE FROM security_events 
                WHERE timestamp < datetime('now', '-90 days') 
                AND resolved = 1
            ''')
            
            self.db_conn.commit()
            logger.debug("Cleaned up old USB device data")
            
        except Exception as e:
            logger.error(f"Error cleaning up old data: {e}")

    # Public API Methods
    def is_usb_connected(self) -> bool:
        """Check if any USB device is currently connected"""
        return len(self.connected_devices) > 0

    def get_usb_path(self) -> Optional[str]:
        """Get path of first connected USB storage device"""
        for device_info in self.connected_devices.values():
            if device_info.get('connection_type') == 'USB_STORAGE':
                return device_info.get('mount_point')
        return None

    def get_usb_devices(self) -> List[Dict]:
        """Get list of all connected USB devices with detailed information"""
        return list(self.connected_devices.values())

    def get_device_history(self, device_id: str) -> List[Dict]:
        """Get connection history for a specific device"""
        return self.device_history.get(device_id, [])

    def get_security_events(self, limit: int = 50) -> List[Dict]:
        """Get recent security events"""
        try:
            cursor = self.db_conn.cursor()
            cursor.execute('''
                SELECT * FROM security_events 
                ORDER BY timestamp DESC 
                LIMIT ?
            ''', (limit,))
            
            columns = [col[0] for col in cursor.description]
            return [dict(zip(columns, row)) for row in cursor.fetchall()]
        except Exception as e:
            logger.error(f"Error getting security events: {e}")
            return []

    def get_statistics(self) -> Dict:
        """Get USB detection statistics"""
        return {
            **self.stats,
            'currently_connected': len(self.connected_devices),
            'total_tracked_devices': len(self.device_history),
            'blocked_devices_count': len(self.blocked_devices),
            'suspicious_devices_count': len(self.suspicious_devices),
            'monitoring_active': self.monitoring_active
        }

    def trust_device(self, device_id: str):
        """Mark a device as trusted"""
        try:
            if device_id in self.connected_devices:
                device_info = self.connected_devices[device_id]
                vendor_id = device_info.get('vendor_id')
                product_id = device_info.get('product_id')
                serial_number = device_info.get('serial_number')
                
                if vendor_id and product_id:
                    device_key = f"{vendor_id}:{product_id}:{serial_number}"
                    self.known_devices[device_key] = {
                        'name': device_info.get('name'),
                        'type': self._classify_device_type(device_info),
                        'is_trusted': True,
                        'risk_level': 'low'
                    }
                    
                    # Update database
                    cursor = self.db_conn.cursor()
                    cursor.execute('''
                        UPDATE usb_devices 
                        SET is_trusted = 1, risk_level = 'low'
                        WHERE vendor_id = ? AND product_id = ? AND serial_number = ?
                    ''', (vendor_id, product_id, serial_number))
                    
                    self.db_conn.commit()
                    logger.info(f"Device {device_id} marked as trusted")
                    
        except Exception as e:
            logger.error(f"Error trusting device: {e}")

    def block_device_manual(self, device_id: str, reason: str = "Manual block"):
        """Manually block a USB device"""
        self._block_device(device_id, reason)

    def export_device_report(self, format: str = 'json') -> str:
        """Export device report in specified format"""
        try:
            report = {
                'timestamp': datetime.now().isoformat(),
                'statistics': self.get_statistics(),
                'connected_devices': self.get_usb_devices(),
                'recent_security_events': self.get_security_events(100),
                'device_history_summary': {
                    device_id: len(history) 
                    for device_id, history in self.device_history.items()
                }
            }
            
            if format.lower() == 'json':
                return json.dumps(report, indent=2)
            elif format.lower() == 'csv':
                return self._export_report_csv(report)
            else:
                return json.dumps(report, indent=2)
                
        except Exception as e:
            logger.error(f"Error exporting device report: {e}")
            return ""

    def _export_report_csv(self, report: Dict) -> str:
        """Export report as CSV"""
        csv_lines = []
        
        # Statistics
        csv_lines.append("Category,Metric,Value")
        for category, metrics in report.get('statistics', {}).items():
            if isinstance(metrics, dict):
                for metric, value in metrics.items():
                    csv_lines.append(f"Statistics,{metric},{value}")
            else:
                csv_lines.append(f"Statistics,{category},{metrics}")
        
        # Connected devices
        csv_lines.append("\nConnected Devices")
        csv_lines.append("Name,Type,Vendor ID,Product ID,Risk Level")
        for device in report.get('connected_devices', []):
            security = device.get('security_analysis', {})
            csv_lines.append(
                f"\"{device.get('name', '')}\","
                f"\"{device.get('connection_type', '')}\","
                f"\"{device.get('vendor_id', '')}\","
                f"\"{device.get('product_id', '')}\","
                f"\"{security.get('risk_level', '')}\""
            )
        
        return "\n".join(csv_lines)

    def cleanup(self):
        """Cleanup resources"""
        try:
            self.stop_monitoring()
            if hasattr(self, 'db_conn'):
                self.db_conn.close()
            logger.info("USB Detector cleanup completed")
        except Exception as e:
            logger.error(f"Error during USB Detector cleanup: {e}")

# Singleton instance
usb_detector_instance = AdvancedUSBDetector()

def get_usb_detector() -> AdvancedUSBDetector:
    """Get the USB detector instance"""
    return usb_detector_instance