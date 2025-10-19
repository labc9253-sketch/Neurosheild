#!/usr/bin/env python3
"""
Advanced File Scanner - Comprehensive Malware Detection Engine
Features: Signature-based detection, Heuristic analysis, Behavioral monitoring, and Real-time protection
"""

import os
import json
import hashlib
import shutil
import zipfile
import tempfile
import threading
import time
import re
import pickle
import platform
from datetime import datetime, timedelta
from pathlib import Path
from typing import Dict, List, Optional, Tuple, Set, Any
import logging
import sqlite3
import psutil
from enum import Enum

# Configure logging
logger = logging.getLogger(__name__)

class ThreatLevel(Enum):
    SAFE = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

class FileType(Enum):
    EXECUTABLE = 1
    SCRIPT = 2
    DOCUMENT = 3
    ARCHIVE = 4
    SYSTEM = 5
    OTHER = 6

class AdvancedFileScanner:
    """
    Advanced file scanning engine with multiple detection techniques
    """
    
    def __init__(self):
        self.signatures = set()
        self.heuristic_rules = {}
        self.suspicious_patterns = []
        self.malicious_ips = set()
        self.domains_blacklist = set()
        self.file_hashes_whitelist = set()
        self.scan_cache = {}
        self.performance_metrics = {}
        self.real_time_monitoring = False
        self.scan_sensitivity = "MEDIUM"  # LOW, MEDIUM, HIGH, AGGRESSIVE
        self.max_file_size = 100 * 1024 * 1024  # 100MB
        self.parallel_scanning = True
        self.scan_threads = []
        
        # Initialize components
        self._initialize_signatures()
        self._initialize_heuristic_rules()
        self._initialize_patterns()
        self._initialize_whitelist()
        
        # Statistics
        self.scan_statistics = {
            'total_files_scanned': 0,
            'threats_detected': 0,
            'files_quarantined': 0,
            'false_positives': 0,
            'scan_duration_total': 0,
            'last_scan_time': None
        }
        
        # Cache for performance
        self.file_cache = {}
        self.cache_expiry = timedelta(hours=1)
        
        logger.info("Advanced File Scanner initialized")

    def _initialize_signatures(self):
        """Initialize virus signatures database"""
        try:
            # Load from multiple signature sources
            signature_sources = [
                'data/signatures.json',
                'data/heuristic_signatures.json',
                'data/behavioral_signatures.json'
            ]
            
            for source in signature_sources:
                if os.path.exists(source):
                    with open(source, 'r') as f:
                        data = json.load(f)
                        if 'signatures' in data:
                            self.signatures.update(data['signatures'])
                        if 'patterns' in data:
                            self.suspicious_patterns.extend(data['patterns'])
            
            # Add emergency signatures
            self._add_emergency_signatures()
            
            logger.info(f"Loaded {len(self.signatures)} signatures and {len(self.suspicious_patterns)} patterns")
            
        except Exception as e:
            logger.error(f"Error loading signatures: {e}")
            self._load_default_signatures()

    def _load_default_signatures(self):
        """Load default emergency signatures"""
        default_signatures = {
            # Common malware patterns
            "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*",
            "d41d8cd98f00b204e9800998ecf8427e",  # Empty file MD5
            "5d41402abc4b2a76b9719d911017c592",  # "hello" MD5
            
            # Suspicious file headers
            "4D5A",  # MZ header (Windows EXE)
            "7F454C46",  # ELF header (Linux)
            "2321",  # Shebang
        }
        
        self.signatures.update(default_signatures)
        logger.warning("Loaded default emergency signatures")

    def _add_emergency_signatures(self):
        """Add emergency threat signatures"""
        emergency_signatures = {
            # Ransomware patterns
            "WannaCry", "NotPetya", "BadRabbit", "Ryuk", "REvil",
            "Locky", "CryptoLocker", "TeslaCrypt", "Cerber",
            
            # Trojan patterns
            "Zeus", "SpyEye", "Carberp", "Citadel", "Shylock",
            "Dridex", "Emotet", "TrickBot", "QakBot",
            
            # Worm patterns
            "Conficker", "Stuxnet", "Flame", "Duqu", "Gauss",
            "Nimda", "CodeRed", "SQLSlammer", "Blaster",
            
            # Rootkit patterns
            "TDSS", "ZeroAccess", "Alureon", "Necurs", "Mebroot"
        }
        
        self.signatures.update(emergency_signatures)

    def _initialize_heuristic_rules(self):
        """Initialize heuristic analysis rules"""
        self.heuristic_rules = {
            'suspicious_strings': [
                # System commands
                "cmd.exe", "powershell", "wscript", "cscript", "schtasks",
                "regsvr32", "rundll32", "mshta", "certutil", "bitsadmin",
                
                # Malicious patterns
                "AutoRun", "Startup", "TaskScheduler", "Registry",
                "Base64", "encoded", "encrypted", "packed", "obfuscated",
                
                # Network related
                "HTTPRequest", "TCPConnect", "UDPListen", "PortScan",
                "DNSQuery", "URLDownload", "WebClient",
                
                # File system operations
                "FileDelete", "FileEncrypt", "FileHide", "AttributeChange",
                "ProcessInjection", "MemoryAllocation", "CodeInjection"
            ],
            
            'suspicious_file_operations': [
                "*.exe", "*.dll", "*.sys", "*.bat", "*.cmd", "*.ps1",
                "*.vbs", "*.js", "*.jar", "*.class", "*.war", "*.scr",
                "*.pif", "*.com", "*.hta", "*.msi", "*.msp", "*.mst"
            ],
            
            'suspicious_registry_paths': [
                "HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
                "HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
                "HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
                "HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
                "HKEY_CLASSES_ROOT\\batfile\\shell\\open\\command",
                "HKEY_CLASSES_ROOT\\cmdfile\\shell\\open\\command"
            ],
            
            'suspicious_process_names': [
                "svchost.exe", "lsass.exe", "csrss.exe", "smss.exe",
                "winlogon.exe", "services.exe", "spoolsv.exe", "explorer.exe"
            ],
            
            'risk_weights': {
                'file_type': {
                    'EXECUTABLE': 30,
                    'SCRIPT': 25,
                    'SYSTEM': 20,
                    'ARCHIVE': 15,
                    'DOCUMENT': 10,
                    'OTHER': 5
                },
                'location': {
                    'SYSTEM_DIR': 25,
                    'STARTUP': 30,
                    'TEMP': 15,
                    'USER_DIR': 10,
                    'OTHER': 5
                },
                'behavior': {
                    'NETWORK_ACCESS': 20,
                    'FILE_CREATION': 15,
                    'REGISTRY_MODIFICATION': 25,
                    'PROCESS_CREATION': 20,
                    'MEMORY_ALLOCATION': 15
                }
            }
        }

    def _initialize_patterns(self):
        """Initialize suspicious patterns for heuristic analysis"""
        self.suspicious_patterns = [
            # Obfuscation patterns
            r"eval\s*\(", r"exec\s*\(", r"base64_decode", r"gzinflate",
            r"str_rot13", r"preg_replace", r"create_function",
            
            # Suspicious JavaScript
            r"document\.write", r"window\.location", r"setTimeout",
            r"setInterval", r"XMLHttpRequest", r"ActiveXObject",
            
            # PowerShell suspicious patterns
            r"Invoke-Expression", r"Start-Process", r"New-Object",
            r"DownloadString", r"WebClient", r"Net.WebClient",
            
            # Network patterns
            r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b",  # IP addresses
            r"http[s]?://[^\s]+",  # URLs
            r"[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}",  # Domain names
            
            # File system patterns
            r"C:\\Windows\\System32", r"/bin/", r"/usr/bin/",
            r"\.\./", r"\.\.\\",  # Path traversal
            
            # Encryption patterns
            r"AES|DES|RSA|RC4|Blowfish", r"encrypt|decrypt",
            r"password|passwd|pwd", r"key|secret|token"
        ]

    def _initialize_whitelist(self):
        """Initialize file hash whitelist"""
        try:
            if os.path.exists('data/whitelist.json'):
                with open('data/whitelist.json', 'r') as f:
                    data = json.load(f)
                    self.file_hashes_whitelist = set(data.get('hashes', []))
        except Exception as e:
            logger.error(f"Error loading whitelist: {e}")

    def get_signature_count(self) -> int:
        """Get total number of loaded signatures"""
        return len(self.signatures)

    def calculate_file_hash(self, filepath: str, algorithm: str = 'md5') -> Optional[str]:
        """Calculate file hash with multiple algorithms"""
        try:
            if not os.path.exists(filepath):
                return None
            
            file_size = os.path.getsize(filepath)
            if file_size > self.max_file_size:
                logger.warning(f"File too large for hash calculation: {filepath}")
                return None
            
            if algorithm.lower() == 'md5':
                hasher = hashlib.md5()
            elif algorithm.lower() == 'sha1':
                hasher = hashlib.sha1()
            elif algorithm.lower() == 'sha256':
                hasher = hashlib.sha256()
            else:
                hasher = hashlib.md5()
            
            with open(filepath, 'rb') as f:
                for chunk in iter(lambda: f.read(4096), b""):
                    hasher.update(chunk)
            
            return hasher.hexdigest()
            
        except Exception as e:
            logger.error(f"Error calculating hash for {filepath}: {e}")
            return None

    def get_file_type(self, filepath: str) -> FileType:
        """Determine file type for risk assessment"""
        filename = filepath.lower()
        
        # Executable files
        if any(filename.endswith(ext) for ext in ['.exe', '.dll', '.sys', '.com', '.scr']):
            return FileType.EXECUTABLE
        
        # Script files
        if any(filename.endswith(ext) for ext in ['.bat', '.cmd', '.ps1', '.vbs', '.js']):
            return FileType.SCRIPT
        
        # Document files
        if any(filename.endswith(ext) for ext in ['.doc', '.docx', '.pdf', '.xls', '.xlsx']):
            return FileType.DOCUMENT
        
        # Archive files
        if any(filename.endswith(ext) for ext in ['.zip', '.rar', '.7z', '.tar', '.gz']):
            return FileType.ARCHIVE
        
        # System files
        if any(filename.endswith(ext) for ext in ['.sys', '.drv', '.ocx', '.cpl']):
            return FileType.SYSTEM
        
        return FileType.OTHER

    def scan_file_signatures(self, filepath: str) -> Optional[Dict]:
        """Scan file using signature-based detection"""
        try:
            # Check cache first
            cache_key = f"{filepath}_{os.path.getsize(filepath)}_{os.path.getmtime(filepath)}"
            if cache_key in self.file_cache:
                cached_result = self.file_cache[cache_key]
                if datetime.now() - cached_result['timestamp'] < self.cache_expiry:
                    return cached_result['result']
            
            # Calculate file hash
            file_hash = self.calculate_file_hash(filepath)
            if not file_hash:
                return None
            
            # Check against whitelist first
            if file_hash in self.file_hashes_whitelist:
                self._update_cache(cache_key, None)
                return None
            
            # Check against known signatures
            if file_hash in self.signatures:
                result = {
                    'file': filepath,
                    'threat': 'Known Malware Signature',
                    'type': 'SIGNATURE',
                    'severity': 'CRITICAL',
                    'hash': file_hash,
                    'description': 'File matches known malware signature',
                    'confidence': 95
                }
                self._update_cache(cache_key, result)
                return result
            
            # Check file content for suspicious patterns
            content_result = self._scan_file_content(filepath)
            if content_result:
                self._update_cache(cache_key, content_result)
                return content_result
            
            self._update_cache(cache_key, None)
            return None
            
        except Exception as e:
            logger.error(f"Error scanning file {filepath}: {e}")
            return None

    def _scan_file_content(self, filepath: str) -> Optional[Dict]:
        """Scan file content for suspicious patterns"""
        try:
            file_size = os.path.getsize(filepath)
            if file_size > 10 * 1024 * 1024:  # 10MB limit for content scanning
                return None
            
            with open(filepath, 'rb') as f:
                content = f.read(1024 * 1024)  # Read first 1MB
                
                # Convert to text for pattern matching (with error handling)
                try:
                    text_content = content.decode('utf-8', errors='ignore')
                except:
                    text_content = content.decode('latin-1', errors='ignore')
                
                # Check for suspicious patterns
                for pattern in self.suspicious_patterns:
                    if re.search(pattern, text_content, re.IGNORECASE):
                        return {
                            'file': filepath,
                            'threat': f'Suspicious Pattern: {pattern}',
                            'type': 'HEURISTIC',
                            'severity': 'MEDIUM',
                            'description': f'File contains suspicious pattern: {pattern}',
                            'confidence': 70
                        }
                
                # Check for specific malicious strings
                for suspicious_string in self.heuristic_rules['suspicious_strings']:
                    if suspicious_string.lower() in text_content.lower():
                        return {
                            'file': filepath,
                            'threat': f'Suspicious String: {suspicious_string}',
                            'type': 'HEURISTIC',
                            'severity': 'HIGH',
                            'description': f'File contains suspicious string: {suspicious_string}',
                            'confidence': 80
                        }
            
            return None
            
        except Exception as e:
            logger.error(f"Error scanning file content {filepath}: {e}")
            return None

    def heuristic_analysis(self, filepath: str) -> Dict:
        """Perform heuristic analysis on file"""
        risk_score = 0
        findings = []
        
        try:
            file_type = self.get_file_type(filepath)
            file_location = self._get_file_location_risk(filepath)
            
            # Base risk from file type
            risk_score += self.heuristic_rules['risk_weights']['file_type'].get(
                file_type.name, 5
            )
            
            # Risk from file location
            risk_score += self.heuristic_rules['risk_weights']['location'].get(
                file_location, 5
            )
            
            # Check file permissions
            if self._has_suspicious_permissions(filepath):
                risk_score += 15
                findings.append("Suspicious file permissions")
            
            # Check file name
            if self._is_suspicious_filename(filepath):
                risk_score += 10
                findings.append("Suspicious file name")
            
            # Check file size anomalies
            if self._has_size_anomaly(filepath):
                risk_score += 8
                findings.append("Unusual file size")
            
            # Check creation/modification time
            if self._has_time_anomaly(filepath):
                risk_score += 7
                findings.append("Suspicious file timestamps")
            
            # Determine threat level
            if risk_score >= 60:
                threat_level = 'CRITICAL'
                confidence = 85
            elif risk_score >= 45:
                threat_level = 'HIGH'
                confidence = 75
            elif risk_score >= 30:
                threat_level = 'MEDIUM'
                confidence = 65
            elif risk_score >= 15:
                threat_level = 'LOW'
                confidence = 55
            else:
                threat_level = 'SAFE'
                confidence = 40
            
            return {
                'risk_score': risk_score,
                'threat_level': threat_level,
                'confidence': confidence,
                'findings': findings,
                'file_type': file_type.name,
                'file_location': file_location
            }
            
        except Exception as e:
            logger.error(f"Error in heuristic analysis for {filepath}: {e}")
            return {
                'risk_score': 0,
                'threat_level': 'SAFE',
                'confidence': 0,
                'findings': ['Analysis error'],
                'file_type': 'UNKNOWN',
                'file_location': 'UNKNOWN'
            }

    def _get_file_location_risk(self, filepath: str) -> str:
        """Determine risk based on file location"""
        filepath_lower = filepath.lower()
        
        if any(path in filepath_lower for path in [
            'windows\\system32', 'windows\\syswow64', 'program files',
            'programdata', 'appdata', 'temp', 'tmp'
        ]):
            return 'SYSTEM_DIR'
        
        if any(path in filepath_lower for path in [
            'startup', 'autostart', 'autorum'
        ]):
            return 'STARTUP'
        
        if any(path in filepath_lower for path in [
            'temp', 'tmp', 'cache'
        ]):
            return 'TEMP'
        
        if any(path in filepath_lower for path in [
            'documents', 'downloads', 'desktop'
        ]):
            return 'USER_DIR'
        
        return 'OTHER'

    def _has_suspicious_permissions(self, filepath: str) -> bool:
        """Check if file has suspicious permissions"""
        try:
            if platform.system() == 'Windows':
                # Windows-specific permission checks
                import win32security
                import ntsecuritycon
                
                sd = win32security.GetFileSecurity(filepath, win32security.DACL_SECURITY_INFORMATION)
                dacl = sd.GetSecurityDescriptorDacl()
                
                if dacl is None:
                    return True  # No DACL means full access
                    
                # Check for excessive permissions
                for ace_index in range(dacl.GetAceCount()):
                    ace = dacl.GetAce(ace_index)
                    mask = ace[1]
                    
                    # Check for write or execute permissions for non-admin users
                    if mask & (ntsecuritycon.FILE_WRITE_DATA | ntsecuritycon.FILE_EXECUTE):
                        return True
                        
            else:
                # Unix/Linux permission checks
                import stat
                file_stat = os.stat(filepath)
                
                # Check for world-writable or executable files
                if file_stat.st_mode & (stat.S_IWOTH | stat.S_IXOTH):
                    return True
            
            return False
            
        except Exception:
            return False

    def _is_suspicious_filename(self, filepath: str) -> bool:
        """Check if filename is suspicious"""
        filename = os.path.basename(filepath).lower()
        
        suspicious_patterns = [
            r"^svchost", r"^lsass", r"^csrss", r"^smss", r"^winlogon",
            r"^services", r"^spoolsv", r"^explorer",
            r"temp", r"tmp", r"cache", r"log", r"config",
            r"update", r"upgrade", r"install", r"setup",
            r"double extension like .pdf.exe",
            r"spaces in executable names"
        ]
        
        for pattern in suspicious_patterns:
            if re.search(pattern, filename):
                return True
        
        # Check for double extensions
        if re.search(r'\.[a-z]{3,4}\.[a-z]{2,4}$', filename):
            return True
        
        return False

    def _has_size_anomaly(self, filepath: str) -> bool:
        """Check for file size anomalies"""
        try:
            file_size = os.path.getsize(filepath)
            
            # Very small executable files
            if filepath.lower().endswith('.exe') and file_size < 1024:
                return True
            
            # Very large text files
            if filepath.lower().endswith(('.txt', '.log')) and file_size > 100 * 1024 * 1024:
                return True
            
            # Zero-byte files in system directories
            if file_size == 0 and 'system' in filepath.lower():
                return True
            
            return False
            
        except:
            return False

    def _has_time_anomaly(self, filepath: str) -> bool:
        """Check for file timestamp anomalies"""
        try:
            create_time = os.path.getctime(filepath)
            modify_time = os.path.getmtime(filepath)
            access_time = os.path.getatime(filepath)
            
            current_time = time.time()
            
            # Future timestamps
            if create_time > current_time or modify_time > current_time:
                return True
            
            # Very recent files in system directories
            time_diff = current_time - modify_time
            if time_diff < 300 and 'system' in filepath.lower():  # 5 minutes
                return True
            
            return False
            
        except:
            return False

    def behavioral_analysis(self, filepath: str) -> Dict:
        """Perform behavioral analysis on executable files"""
        try:
            if not filepath.lower().endswith(('.exe', '.dll', '.bat', '.ps1')):
                return {
                    'suspicious': False,
                    'behaviors': [],
                    'risk_level': 'LOW'
                }
            
            behaviors = []
            risk_level = 'LOW'
            
            # Simulate behavioral analysis
            # In a real implementation, this would involve sandbox execution
            
            # Check for network-related behaviors
            if self._detect_network_behavior(filepath):
                behaviors.append("Network communication detected")
                risk_level = 'MEDIUM'
            
            # Check for file system behaviors
            if self._detect_filesystem_behavior(filepath):
                behaviors.append("File system modifications detected")
                risk_level = 'MEDIUM'
            
            # Check for registry behaviors
            if self._detect_registry_behavior(filepath):
                behaviors.append("Registry modifications detected")
                risk_level = 'HIGH'
            
            # Check for process behaviors
            if self._detect_process_behavior(filepath):
                behaviors.append("Process creation/injection detected")
                risk_level = 'HIGH'
            
            return {
                'suspicious': len(behaviors) > 0,
                'behaviors': behaviors,
                'risk_level': risk_level,
                'confidence': min(80, len(behaviors) * 20)
            }
            
        except Exception as e:
            logger.error(f"Error in behavioral analysis for {filepath}: {e}")
            return {
                'suspicious': False,
                'behaviors': ['Analysis error'],
                'risk_level': 'LOW',
                'confidence': 0
            }

    def _detect_network_behavior(self, filepath: str) -> bool:
        """Detect network-related behaviors"""
        # Analyze file for network-related API calls or patterns
        network_indicators = [
            "socket", "connect", "send", "receive", "HTTP", "TCP", "UDP",
            "DNS", "URL", "download", "upload", "port", "bind", "listen"
        ]
        
        try:
            with open(filepath, 'rb') as f:
                content = f.read(8192)  # Read first 8KB
                text_content = content.decode('utf-8', errors='ignore')
                
                for indicator in network_indicators:
                    if indicator.lower() in text_content.lower():
                        return True
        except:
            pass
        
        return False

    def _detect_filesystem_behavior(self, filepath: str) -> bool:
        """Detect file system-related behaviors"""
        filesystem_indicators = [
            "CreateFile", "WriteFile", "DeleteFile", "MoveFile",
            "CopyFile", "SetFileAttributes", "FindFirstFile",
            "directory", "folder", "path", "C:\\", "/home/"
        ]
        
        try:
            with open(filepath, 'rb') as f:
                content = f.read(8192)
                text_content = content.decode('utf-8', errors='ignore')
                
                for indicator in filesystem_indicators:
                    if indicator.lower() in text_content.lower():
                        return True
        except:
            pass
        
        return False

    def _detect_registry_behavior(self, filepath: str) -> bool:
        """Detect registry-related behaviors"""
        registry_indicators = [
            "RegCreateKey", "RegSetValue", "RegDeleteKey", "RegOpenKey",
            "HKEY_", "Registry", "RunOnce", "AutoStart"
        ]
        
        try:
            with open(filepath, 'rb') as f:
                content = f.read(8192)
                text_content = content.decode('utf-8', errors='ignore')
                
                for indicator in registry_indicators:
                    if indicator.lower() in text_content.lower():
                        return True
        except:
            pass
        
        return False

    def _detect_process_behavior(self, filepath: str) -> bool:
        """Detect process-related behaviors"""
        process_indicators = [
            "CreateProcess", "ShellExecute", "WinExec", "System",
            "Process", "Thread", "Inject", "LoadLibrary"
        ]
        
        try:
            with open(filepath, 'rb') as f:
                content = f.read(8192)
                text_content = content.decode('utf-8', errors='ignore')
                
                for indicator in process_indicators:
                    if indicator.lower() in text_content.lower():
                        return True
        except:
            pass
        
        return False

    def comprehensive_scan(self, filepath: str) -> Optional[Dict]:
        """Perform comprehensive multi-layered scan on file"""
        start_time = time.time()
        
        try:
            # Skip if file doesn't exist
            if not os.path.exists(filepath):
                return None
            
            # Skip system files and directories
            if os.path.isdir(filepath):
                return None
            
            # Update statistics
            self.scan_statistics['total_files_scanned'] += 1
            
            # Layer 1: Signature-based scanning
            signature_result = self.scan_file_signatures(filepath)
            if signature_result:
                self.scan_statistics['threats_detected'] += 1
                signature_result['scan_layers'] = ['SIGNATURE']
                signature_result['scan_duration'] = time.time() - start_time
                return signature_result
            
            # Layer 2: Heuristic analysis
            heuristic_result = self.heuristic_analysis(filepath)
            if heuristic_result['threat_level'] in ['HIGH', 'CRITICAL']:
                self.scan_statistics['threats_detected'] += 1
                result = {
                    'file': filepath,
                    'threat': 'Heuristic Threat Detection',
                    'type': 'HEURISTIC',
                    'severity': heuristic_result['threat_level'],
                    'description': f'Heuristic analysis detected suspicious characteristics: {", ".join(heuristic_result["findings"])}',
                    'confidence': heuristic_result['confidence'],
                    'risk_score': heuristic_result['risk_score'],
                    'scan_layers': ['HEURISTIC'],
                    'scan_duration': time.time() - start_time
                }
                return result
            
            # Layer 3: Behavioral analysis (for executables)
            if filepath.lower().endswith(('.exe', '.dll', '.bat', '.ps1')):
                behavior_result = self.behavioral_analysis(filepath)
                if behavior_result['suspicious'] and behavior_result['risk_level'] in ['HIGH', 'CRITICAL']:
                    self.scan_statistics['threats_detected'] += 1
                    result = {
                        'file': filepath,
                        'threat': 'Suspicious Behavior Detected',
                        'type': 'BEHAVIORAL',
                        'severity': behavior_result['risk_level'],
                        'description': f'Behavioral analysis detected suspicious activities: {", ".join(behavior_result["behaviors"])}',
                        'confidence': behavior_result['confidence'],
                        'scan_layers': ['BEHAVIORAL'],
                        'scan_duration': time.time() - start_time
                    }
                    return result
            
            # No threats detected
            scan_duration = time.time() - start_time
            self.scan_statistics['scan_duration_total'] += scan_duration
            
            return None
            
        except Exception as e:
            logger.error(f"Error in comprehensive scan for {filepath}: {e}")
            return None

    def scan_directory(self, directory: str, max_files: int = 1000) -> Dict:
        """Scan directory recursively with comprehensive analysis"""
        start_time = time.time()
        threats_found = []
        files_scanned = 0
        
        try:
            for root, dirs, files in os.walk(directory):
                for file in files:
                    if files_scanned >= max_files:
                        break
                    
                    filepath = os.path.join(root, file)
                    
                    try:
                        result = self.comprehensive_scan(filepath)
                        if result:
                            threats_found.append(result)
                        
                        files_scanned += 1
                        
                        # Yield progress for long scans
                        if files_scanned % 100 == 0:
                            logger.info(f"Scanned {files_scanned} files in {directory}, threats found: {len(threats_found)}")
                            
                    except (PermissionError, FileNotFoundError):
                        continue
                    except Exception as e:
                        logger.error(f"Error scanning {filepath}: {e}")
                        continue
                
                if files_scanned >= max_files:
                    break
        
        except Exception as e:
            logger.error(f"Error scanning directory {directory}: {e}")
        
        scan_duration = time.time() - start_time
        
        return {
            'scanned_files': files_scanned,
            'infected_files': len([t for t in threats_found if t['severity'] in ['HIGH', 'CRITICAL']]),
            'suspicious_files': len([t for t in threats_found if t['severity'] in ['LOW', 'MEDIUM']]),
            'threats_found': threats_found,
            'scan_duration': scan_duration,
            'scan_time': datetime.now().isoformat(),
            'directory': directory
        }

    def scan_usb(self, usb_path: str) -> Dict:
        """Scan USB device with enhanced detection"""
        logger.info(f"Starting USB scan on {usb_path}")
        return self.scan_directory(usb_path, max_files=500)

    def quick_scan(self) -> Dict:
        """Perform quick scan of common infection points"""
        scan_paths = [
            os.path.expanduser("~/Downloads"),
            os.path.expanduser("~/Desktop"),
            os.path.expanduser("~/Documents"),
            os.path.expanduser("~/AppData/Local/Temp"),
            os.path.expanduser("~/AppData/Roaming")
        ]
        
        all_threats = []
        total_files = 0
        
        for path in scan_paths:
            if os.path.exists(path):
                result = self.scan_directory(path, max_files=100)
                all_threats.extend(result['threats_found'])
                total_files += result['scanned_files']
        
        return {
            'scanned_files': total_files,
            'infected_files': len([t for t in all_threats if t['severity'] in ['HIGH', 'CRITICAL']]),
            'suspicious_files': len([t for t in all_threats if t['severity'] in ['LOW', 'MEDIUM']]),
            'threats_found': all_threats,
            'scan_time': datetime.now().isoformat(),
            'scan_type': 'QUICK'
        }

    def full_scan(self) -> Dict:
        """Perform full system scan (limited for demonstration)"""
        # Limit full scan to avoid system overload
        scan_paths = [
            os.path.expanduser("~"),
            "C:\\" if platform.system() == "Windows" else "/home"
        ]
        
        all_threats = []
        total_files = 0
        
        for path in scan_paths[:1]:  # Limit to first path for safety
            if os.path.exists(path):
                result = self.scan_directory(path, max_files=1000)
                all_threats.extend(result['threats_found'])
                total_files += result['scanned_files']
        
        return {
            'scanned_files': total_files,
            'infected_files': len([t for t in all_threats if t['severity'] in ['HIGH', 'CRITICAL']]),
            'suspicious_files': len([t for t in all_threats if t['severity'] in ['LOW', 'MEDIUM']]),
            'threats_found': all_threats,
            'scan_time': datetime.now().isoformat(),
            'scan_type': 'FULL'
        }

    def custom_scan(self, path: str) -> Dict:
        """Scan custom directory"""
        if not os.path.exists(path):
            return {
                'scanned_files': 0,
                'infected_files': 0,
                'suspicious_files': 0,
                'threats_found': [],
                'error': 'Path does not exist'
            }
        
        return self.scan_directory(path)

    def get_files_from_path(self, path: str, max_files: int = 100) -> List[str]:
        """Get list of files from path for scanning"""
        files = []
        try:
            for root, dirs, filenames in os.walk(path):
                for filename in filenames:
                    if len(files) >= max_files:
                        return files
                    filepath = os.path.join(root, filename)
                    files.append(filepath)
        except PermissionError:
            pass
        return files

    def get_quick_scan_files(self) -> List[str]:
        """Get files for quick scan"""
        scan_paths = [
            os.path.expanduser("~/Downloads"),
            os.path.expanduser("~/Desktop"),
            os.path.expanduser("~/Documents")
        ]
        
        files = []
        for path in scan_paths:
            if os.path.exists(path):
                files.extend(self.get_files_from_path(path, 50))
        return files[:100]  # Limit for quick scan

    def get_system_files(self) -> List[str]:
        """Get system files for full scan (limited)"""
        system_paths = [
            os.path.expanduser("~"),
            "C:\\Windows\\System32" if platform.system() == "Windows" else "/usr/bin"
        ]
        
        files = []
        for path in system_paths:
            if os.path.exists(path):
                files.extend(self.get_files_from_path(path, 500))
        return files[:1000]  # Safety limit

    def quarantine_file(self, filepath: str) -> bool:
        """Quarantine infected file with backup"""
        try:
            if not os.path.exists(filepath):
                return False
            
            quarantine_dir = 'data/quarantine'
            os.makedirs(quarantine_dir, exist_ok=True)
            
            filename = os.path.basename(filepath)
            timestamp = int(time.time())
            quarantine_path = os.path.join(quarantine_dir, f"quarantined_{timestamp}_{filename}")
            
            # Create backup before moving
            backup_dir = 'data/backups'
            os.makedirs(backup_dir, exist_ok=True)
            backup_path = os.path.join(backup_dir, f"backup_{timestamp}_{filename}")
            
            try:
                shutil.copy2(filepath, backup_path)
            except:
                pass  # Backup is optional
            
            # Move to quarantine
            shutil.move(filepath, quarantine_path)
            
            # Update statistics
            self.scan_statistics['files_quarantined'] += 1
            
            logger.info(f"File quarantined: {filepath} -> {quarantine_path}")
            return True
            
        except Exception as e:
            logger.error(f"Error quarantining file {filepath}: {e}")
            return False

    def restore_file(self, quarantined_path: str, original_path: str) -> bool:
        """Restore file from quarantine"""
        try:
            if not os.path.exists(quarantined_path):
                return False
            
            # Ensure destination directory exists
            os.makedirs(os.path.dirname(original_path), exist_ok=True)
            
            # Move file back to original location
            shutil.move(quarantined_path, original_path)
            
            logger.info(f"File restored: {quarantined_path} -> {original_path}")
            return True
            
        except Exception as e:
            logger.error(f"Error restoring file {quarantined_path}: {e}")
            return False

    def update_signatures(self) -> bool:
        """Update virus signatures from online sources"""
        try:
            # In a real implementation, this would download from security vendors
            # For now, we'll simulate signature updates
            
            new_signatures = {
                "emergency_threat_001", "emergency_threat_002",
                "latest_malware_hash_001", "latest_malware_hash_002"
            }
            
            self.signatures.update(new_signatures)
            
            # Save updated signatures
            self._save_signatures()
            
            logger.info("Virus signatures updated successfully")
            return True
            
        except Exception as e:
            logger.error(f"Error updating signatures: {e}")
            return False

    def _save_signatures(self):
        """Save signatures to file"""
        try:
            with open('data/signatures.json', 'w') as f:
                json.dump({
                    'signatures': list(self.signatures),
                    'last_updated': datetime.now().isoformat(),
                    'signature_count': len(self.signatures)
                }, f, indent=2)
        except Exception as e:
            logger.error(f"Error saving signatures: {e}")

    def _update_cache(self, key: str, result: Optional[Dict]):
        """Update scan cache"""
        self.file_cache[key] = {
            'result': result,
            'timestamp': datetime.now()
        }
        
        # Clean expired cache entries
        current_time = datetime.now()
        expired_keys = [
            k for k, v in self.file_cache.items()
            if current_time - v['timestamp'] > self.cache_expiry
        ]
        
        for expired_key in expired_keys:
            del self.file_cache[expired_key]

    def get_scan_statistics(self) -> Dict:
        """Get comprehensive scan statistics"""
        return {
            **self.scan_statistics,
            'signature_count': len(self.signatures),
            'cache_size': len(self.file_cache),
            'whitelist_size': len(self.file_hashes_whitelist),
            'avg_scan_time': (
                self.scan_statistics['scan_duration_total'] / 
                max(1, self.scan_statistics['total_files_scanned'])
            ),
            'detection_rate': (
                self.scan_statistics['threats_detected'] / 
                max(1, self.scan_statistics['total_files_scanned']) * 100
            )
        }

    def export_scan_report(self, scan_results: Dict, format: str = 'json') -> str:
        """Export scan results in specified format"""
        try:
            if format.lower() == 'json':
                return json.dumps(scan_results, indent=2)
            elif format.lower() == 'csv':
                return self._export_to_csv(scan_results)
            elif format.lower() == 'html':
                return self._export_to_html(scan_results)
            else:
                return json.dumps(scan_results, indent=2)
        except Exception as e:
            logger.error(f"Error exporting scan report: {e}")
            return ""

    def _export_to_csv(self, scan_results: Dict) -> str:
        """Export scan results to CSV format"""
        csv_lines = [
            "File,Threat,Type,Severity,Description,Confidence,Scan Time"
        ]
        
        for threat in scan_results.get('threats_found', []):
            csv_lines.append(
                f'"{threat.get("file", "")}","{threat.get("threat", "")}",'
                f'"{threat.get("type", "")}","{threat.get("severity", "")}",'
                f'"{threat.get("description", "")}",{threat.get("confidence", 0)},'
                f'"{scan_results.get("scan_time", "")}"'
            )
        
        return "\n".join(csv_lines)

    def _export_to_html(self, scan_results: Dict) -> str:
        """Export scan results to HTML format"""
        html = f"""
        <!DOCTYPE html>
        <html>
        <head>
            <title>Antivirus Scan Report</title>
            <style>
                body {{ font-family: Arial, sans-serif; margin: 20px; }}
                .header {{ background: #f0f0f0; padding: 20px; border-radius: 5px; }}
                .threat {{ border: 1px solid #ddd; margin: 10px 0; padding: 15px; border-radius: 5px; }}
                .critical {{ background: #ffebee; border-left: 5px solid #f44336; }}
                .high {{ background: #fff3e0; border-left: 5px solid #ff9800; }}
                .medium {{ background: #fff9c4; border-left: 5px solid #ffeb3b; }}
                .low {{ background: #f1f8e9; border-left: 5px solid #8bc34a; }}
            </style>
        </head>
        <body>
            <div class="header">
                <h1>Antivirus Scan Report</h1>
                <p>Scan Time: {scan_results.get('scan_time', 'Unknown')}</p>
                <p>Files Scanned: {scan_results.get('scanned_files', 0)}</p>
                <p>Threats Found: {scan_results.get('infected_files', 0)}</p>
            </div>
        """
        
        for threat in scan_results.get('threats_found', []):
            severity_class = threat.get('severity', '').lower()
            html += f"""
            <div class="threat {severity_class}">
                <h3>{threat.get('file', 'Unknown File')}</h3>
                <p><strong>Threat:</strong> {threat.get('threat', 'Unknown')}</p>
                <p><strong>Type:</strong> {threat.get('type', 'Unknown')}</p>
                <p><strong>Severity:</strong> {threat.get('severity', 'Unknown')}</p>
                <p><strong>Description:</strong> {threat.get('description', 'No description')}</p>
                <p><strong>Confidence:</strong> {threat.get('confidence', 0)}%</p>
            </div>
            """
        
        html += "</body></html>"
        return html

    def cleanup(self):
        """Cleanup resources and stop monitoring"""
        try:
            # Stop any active scan threads
            for thread in self.scan_threads:
                if thread.is_alive():
                    thread.join(timeout=1)
            
            # Save current state
            self._save_signatures()
            
            logger.info("Advanced File Scanner cleanup completed")
            
        except Exception as e:
            logger.error(f"Error during scanner cleanup: {e}")

# Singleton instance
scanner_instance = AdvancedFileScanner()

def get_scanner() -> AdvancedFileScanner:
    """Get the scanner instance"""
    return scanner_instance