#!/usr/bin/env python3
"""
Enhanced Heuristic Analyzer - Advanced Behavioral Analysis and Anomaly Detection
Features: Machine learning patterns, behavioral analysis, entropy calculation, and advanced threat detection
"""

import os
import json
import hashlib
import math
import re
import threading
import time
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Tuple, Set, Any
from pathlib import Path
import logging
import pickle
import zlib
import base64
from collections import defaultdict, Counter
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.cluster import DBSCAN
import warnings
warnings.filterwarnings('ignore')

# Configure logging
logger = logging.getLogger(__name__)

class ThreatCategory(Enum):
    MALWARE = "malware"
    RANSOMWARE = "ransomware"
    TROJAN = "trojan"
    SPYWARE = "spyware"
    ADWARE = "adware"
    ROOTKIT = "rootkit"
    EXPLOIT = "exploit"
    PHISHING = "phishing"
    SUSPICIOUS = "suspicious"
    UNKNOWN = "unknown"

class BehavioralPattern(Enum):
    FILE_ENCRYPTION = "file_encryption"
    NETWORK_COMMUNICATION = "network_communication"
    PROCESS_INJECTION = "process_injection"
    REGISTRY_MODIFICATION = "registry_modification"
    SYSTEM_CALL_INTERCEPTION = "system_call_interception"
    ANTI_DEBUGGING = "anti_debugging"
    CODE_OBFUSCATION = "code_obfuscation"
    PERSISTENCE_MECHANISM = "persistence_mechanism"
    DATA_EXFILTRATION = "data_exfiltration"
    PRIVILEGE_ESCALATION = "privilege_escalation"

class AdvancedHeuristicAnalyzer:
    """
    Advanced heuristic analysis engine with machine learning capabilities
    """
    
    def __init__(self):
        self.enabled = True
        self.analysis_depth = "DEEP"  # QUICK, STANDARD, DEEP
        self.ml_enabled = True
        self.entropy_threshold = 7.0
        self.suspicious_threshold = 0.7
        
        # Pattern databases
        self.malware_patterns = {}
        self.behavioral_patterns = {}
        self.entropy_patterns = {}
        self.signature_patterns = {}
        
        # Machine learning models
        self.ml_models = {}
        self.feature_vectors = {}
        self.anomaly_detector = None
        
        # Statistical data
        self.analysis_statistics = {
            'files_analyzed': 0,
            'threats_detected': 0,
            'false_positives': 0,
            'analysis_time_total': 0,
            'patterns_loaded': 0
        }
        
        # Cache for performance
        self.analysis_cache = {}
        self.cache_max_size = 10000
        self.cache_expiry = timedelta(hours=24)
        
        # Learning system
        self.learning_enabled = True
        self.feedback_system = {}
        
        # Initialize components
        self._load_pattern_databases()
        self._initialize_ml_models()
        self._load_behavioral_profiles()
        
        logger.info("Advanced Heuristic Analyzer initialized")

    def _load_pattern_databases(self):
        """Load comprehensive pattern databases for heuristic analysis"""
        try:
            # Load malware patterns
            patterns_file = 'data/heuristic_patterns.json'
            if os.path.exists(patterns_file):
                with open(patterns_file, 'r') as f:
                    patterns_data = json.load(f)
                    self.malware_patterns = patterns_data.get('malware_patterns', {})
                    self.behavioral_patterns = patterns_data.get('behavioral_patterns', {})
                    self.entropy_patterns = patterns_data.get('entropy_patterns', {})
                    self.signature_patterns = patterns_data.get('signature_patterns', {})
            
            # Load additional patterns from multiple sources
            self._load_yara_rules()
            self._load_custom_patterns()
            self._load_entropy_baselines()
            
            self.analysis_statistics['patterns_loaded'] = (
                len(self.malware_patterns) + len(self.behavioral_patterns) +
                len(self.entropy_patterns) + len(self.signature_patterns)
            )
            
            logger.info(f"Loaded {self.analysis_statistics['patterns_loaded']} heuristic patterns")
            
        except Exception as e:
            logger.error(f"Error loading pattern databases: {e}")
            self._load_default_patterns()

    def _load_default_patterns(self):
        """Load default emergency patterns"""
        # Malware behavioral patterns
        self.malware_patterns = {
            'file_encryption': {
                'patterns': [
                    r'AES|DES|RSA|RC4|Blowfish',
                    r'encrypt|decrypt|cipher',
                    r'CryptoAPI|OpenSSL|libcrypto'
                ],
                'weight': 0.8,
                'category': ThreatCategory.RANSOMWARE
            },
            'network_communication': {
                'patterns': [
                    r'socket|connect|send|recv',
                    r'HTTP|TCP|UDP|DNS',
                    r'URLDownloadToFile|InternetOpen'
                ],
                'weight': 0.6,
                'category': ThreatCategory.SPYWARE
            },
            'process_injection': {
                'patterns': [
                    r'CreateRemoteThread|WriteProcessMemory',
                    r'VirtualAllocEx|SetThreadContext',
                    r'LoadLibrary|GetProcAddress'
                ],
                'weight': 0.9,
                'category': ThreatCategory.TROJAN
            }
        }
        
        # Entropy patterns for packed/encrypted content
        self.entropy_patterns = {
            'high_entropy': {'threshold': 7.5, 'weight': 0.7},
            'medium_entropy': {'threshold': 6.5, 'weight': 0.4},
            'low_entropy': {'threshold': 5.0, 'weight': 0.1}
        }
        
        logger.warning("Loaded default heuristic patterns")

    def _load_yara_rules(self):
        """Load YARA rules for pattern matching"""
        try:
            yara_rules_dir = 'data/yara_rules'
            if os.path.exists(yara_rules_dir):
                for rule_file in os.listdir(yara_rules_dir):
                    if rule_file.endswith('.yar') or rule_file.endswith('.yara'):
                        self._parse_yara_rule(os.path.join(yara_rules_dir, rule_file))
        except Exception as e:
            logger.error(f"Error loading YARA rules: {e}")

    def _parse_yara_rule(self, rule_path: str):
        """Parse YARA rule file"""
        try:
            with open(rule_path, 'r') as f:
                content = f.read()
                
            # Simple YARA rule parsing (simplified)
            rule_matches = re.findall(r'rule\s+(\w+)\s*{([^}]+)}', content, re.DOTALL)
            for rule_name, rule_body in rule_matches:
                # Extract strings and conditions
                strings_section = re.search(r'strings:\s*([^}]+)', rule_body, re.DOTALL)
                if strings_section:
                    strings_content = strings_section.group(1)
                    # Extract hex strings and text strings
                    hex_strings = re.findall(r'\$[\w]+\s*=\s*{([^}]+)}', strings_content)
                    text_strings = re.findall(r'\$[\w]+\s*=\s*"([^"]+)"', strings_content)
                    
                    # Add to signature patterns
                    self.signature_patterns[rule_name] = {
                        'hex_patterns': hex_strings,
                        'text_patterns': text_strings,
                        'source': os.path.basename(rule_path)
                    }
                    
        except Exception as e:
            logger.error(f"Error parsing YARA rule {rule_path}: {e}")

    def _load_custom_patterns(self):
        """Load custom heuristic patterns"""
        try:
            custom_patterns_file = 'data/custom_patterns.json'
            if os.path.exists(custom_patterns_file):
                with open(custom_patterns_file, 'r') as f:
                    custom_patterns = json.load(f)
                    self.malware_patterns.update(custom_patterns.get('malware', {}))
                    self.behavioral_patterns.update(custom_patterns.get('behavioral', {}))
        except Exception as e:
            logger.error(f"Error loading custom patterns: {e}")

    def _load_entropy_baselines(self):
        """Load entropy baselines for different file types"""
        try:
            entropy_file = 'data/entropy_baselines.json'
            if os.path.exists(entropy_file):
                with open(entropy_file, 'r') as f:
                    self.entropy_baselines = json.load(f)
            else:
                # Default entropy baselines
                self.entropy_baselines = {
                    'text': 4.5,
                    'executable': 6.2,
                    'compressed': 7.8,
                    'encrypted': 7.9,
                    'image': 5.1,
                    'document': 5.8
                }
        except Exception as e:
            logger.error(f"Error loading entropy baselines: {e}")

    def _initialize_ml_models(self):
        """Initialize machine learning models for anomaly detection"""
        try:
            if self.ml_enabled:
                # Isolation Forest for anomaly detection
                self.anomaly_detector = IsolationForest(
                    n_estimators=100,
                    contamination=0.1,
                    random_state=42
                )
                
                # Load pre-trained models if available
                models_dir = 'data/ml_models'
                if os.path.exists(models_dir):
                    self._load_trained_models(models_dir)
                else:
                    logger.info("No pre-trained ML models found, will train with new data")
                
                logger.info("Machine learning models initialized")
                
        except Exception as e:
            logger.error(f"Error initializing ML models: {e}")
            self.ml_enabled = False

    def _load_trained_models(self, models_dir: str):
        """Load pre-trained machine learning models"""
        try:
            model_files = {
                'anomaly_detector': 'anomaly_detector.pkl',
                'feature_scaler': 'feature_scaler.pkl',
                'cluster_model': 'cluster_model.pkl'
            }
            
            for model_name, filename in model_files.items():
                model_path = os.path.join(models_dir, filename)
                if os.path.exists(model_path):
                    with open(model_path, 'rb') as f:
                        self.ml_models[model_name] = pickle.load(f)
                    logger.info(f"Loaded {model_name} from {model_path}")
                    
        except Exception as e:
            logger.error(f"Error loading trained models: {e}")

    def _load_behavioral_profiles(self):
        """Load behavioral profiles for known applications"""
        try:
            profiles_file = 'data/behavioral_profiles.json'
            if os.path.exists(profiles_file):
                with open(profiles_file, 'r') as f:
                    self.behavioral_profiles = json.load(f)
            else:
                self.behavioral_profiles = {}
                
            logger.info(f"Loaded {len(self.behavioral_profiles)} behavioral profiles")
            
        except Exception as e:
            logger.error(f"Error loading behavioral profiles: {e}")
            self.behavioral_profiles = {}

    def analyze_file(self, filepath: str) -> Dict[str, Any]:
        """
        Perform comprehensive heuristic analysis on a file
        """
        start_time = time.time()
        
        try:
            # Check cache first
            cache_key = self._get_file_cache_key(filepath)
            cached_result = self._get_cached_analysis(cache_key)
            if cached_result:
                return cached_result
            
            # Basic file validation
            if not os.path.exists(filepath) or os.path.isdir(filepath):
                return self._create_analysis_result('SAFE', 0, [], "Invalid file path")
            
            file_size = os.path.getsize(filepath)
            if file_size == 0:
                return self._create_analysis_result('SAFE', 0, [], "Empty file")
            
            # Perform multi-layered analysis
            analysis_results = []
            
            # Layer 1: Basic heuristic analysis
            basic_analysis = self._perform_basic_heuristic_analysis(filepath)
            analysis_results.extend(basic_analysis)
            
            # Layer 2: Entropy analysis
            entropy_analysis = self._perform_entropy_analysis(filepath)
            analysis_results.extend(entropy_analysis)
            
            # Layer 3: Behavioral pattern analysis
            behavioral_analysis = self._perform_behavioral_analysis(filepath)
            analysis_results.extend(behavioral_analysis)
            
            # Layer 4: Signature-based analysis
            signature_analysis = self._perform_signature_analysis(filepath)
            analysis_results.extend(signature_analysis)
            
            # Layer 5: Machine learning analysis (if enabled)
            if self.ml_enabled:
                ml_analysis = self._perform_ml_analysis(filepath)
                analysis_results.extend(ml_analysis)
            
            # Calculate overall risk score
            risk_score = self._calculate_risk_score(analysis_results)
            threat_level = self._determine_threat_level(risk_score)
            
            # Update statistics
            self._update_analysis_statistics(start_time, len(analysis_results))
            
            # Create final result
            result = self._create_analysis_result(
                threat_level, risk_score, analysis_results,
                f"Heuristic analysis completed with {len(analysis_results)} findings"
            )
            
            # Cache the result
            self._cache_analysis(cache_key, result)
            
            return result
            
        except Exception as e:
            logger.error(f"Error analyzing file {filepath}: {e}")
            return self._create_analysis_result(
                'UNKNOWN', 0, [],
                f"Analysis error: {str(e)}"
            )

    def _perform_basic_heuristic_analysis(self, filepath: str) -> List[Dict]:
        """Perform basic heuristic analysis"""
        findings = []
        
        try:
            filename = os.path.basename(filepath).lower()
            file_extension = os.path.splitext(filepath)[1].lower()
            
            # Check filename patterns
            filename_findings = self._analyze_filename_patterns(filename)
            findings.extend(filename_findings)
            
            # Check file extension anomalies
            extension_findings = self._analyze_file_extension(file_extension, filename)
            findings.extend(extension_findings)
            
            # Check file size anomalies
            size_findings = self._analyze_file_size(filepath)
            findings.extend(size_findings)
            
            # Check file location
            location_findings = self._analyze_file_location(filepath)
            findings.extend(location_findings)
            
        except Exception as e:
            logger.error(f"Error in basic heuristic analysis: {e}")
            
        return findings

    def _analyze_filename_patterns(self, filename: str) -> List[Dict]:
        """Analyze filename for suspicious patterns"""
        findings = []
        
        suspicious_patterns = [
            (r'\.exe\.jpg$|\.exe\.pdf$|\.exe\.txt$', 'Double extension', 0.8),
            (r'^svchost\.exe$|^lsass\.exe$|^csrss\.exe$', 'System process impersonation', 0.9),
            (r'install|update|upgrade|setup', 'Installation mimicry', 0.5),
            (r'[0-9a-f]{32}', 'MD5 hash-like filename', 0.6),
            (r'^[0-9]+\.exe$', 'Numerical filename', 0.4),
            (r'temp|tmp|cache', 'Temporary file naming', 0.3)
        ]
        
        for pattern, description, weight in suspicious_patterns:
            if re.search(pattern, filename, re.IGNORECASE):
                findings.append({
                    'type': 'FILENAME_PATTERN',
                    'description': f"{description}: {filename}",
                    'risk_level': 'MEDIUM' if weight < 0.7 else 'HIGH',
                    'confidence': weight,
                    'pattern': pattern
                })
        
        return findings

    def _analyze_file_extension(self, extension: str, filename: str) -> List[Dict]:
        """Analyze file extension for anomalies"""
        findings = []
        
        extension_anomalies = {
            '.exe': {'expected': r'\.exe$', 'weight': 0.7},
            '.dll': {'expected': r'\.dll$', 'weight': 0.7},
            '.scr': {'expected': r'\.scr$', 'weight': 0.8},
            '.pif': {'expected': r'\.pif$', 'weight': 0.8},
            '.com': {'expected': r'\.com$', 'weight': 0.8},
            '.bat': {'expected': r'\.bat$', 'weight': 0.6},
            '.cmd': {'expected': r'\.cmd$', 'weight': 0.6},
            '.ps1': {'expected': r'\.ps1$', 'weight': 0.7},
            '.vbs': {'expected': r'\.vbs$', 'weight': 0.7},
            '.js': {'expected': r'\.js$', 'weight': 0.6}
        }
        
        if extension in extension_anomalies:
            anomaly_info = extension_anomalies[extension]
            expected_pattern = anomaly_info['expected']
            
            if not re.search(expected_pattern, filename, re.IGNORECASE):
                findings.append({
                    'type': 'EXTENSION_ANOMALY',
                    'description': f"Suspicious file extension usage: {extension}",
                    'risk_level': 'HIGH',
                    'confidence': anomaly_info['weight'],
                    'details': f"Extension {extension} doesn't match filename pattern"
                })
        
        return findings

    def _analyze_file_size(self, filepath: str) -> List[Dict]:
        """Analyze file size for anomalies"""
        findings = []
        
        try:
            file_size = os.path.getsize(filepath)
            filename = os.path.basename(filepath).lower()
            
            # Very small executable files
            if filename.endswith('.exe') and file_size < 1024:
                findings.append({
                    'type': 'SIZE_ANOMALY',
                    'description': "Very small executable file",
                    'risk_level': 'HIGH',
                    'confidence': 0.8,
                    'details': f"Executable size: {file_size} bytes"
                })
            
            # Very large text files
            if filename.endswith(('.txt', '.log')) and file_size > 100 * 1024 * 1024:
                findings.append({
                    'type': 'SIZE_ANOMALY',
                    'description': "Very large text file",
                    'risk_level': 'MEDIUM',
                    'confidence': 0.6,
                    'details': f"Text file size: {file_size} bytes"
                })
            
            # Zero-byte files in system directories
            if file_size == 0 and any(path in filepath.lower() for path in ['system32', 'windows']):
                findings.append({
                    'type': 'SIZE_ANOMALY',
                    'description': "Zero-byte file in system directory",
                    'risk_level': 'MEDIUM',
                    'confidence': 0.5,
                    'details': "File has 0 bytes in system location"
                })
                
        except Exception as e:
            logger.error(f"Error analyzing file size: {e}")
            
        return findings

    def _analyze_file_location(self, filepath: str) -> List[Dict]:
        """Analyze file location for suspicious placement"""
        findings = []
        
        suspicious_locations = [
            (r'.*\\Windows\\System32\\', 'System32 directory', 0.7),
            (r'.*\\Windows\\SysWOW64\\', 'SysWOW64 directory', 0.7),
            (r'.*\\ProgramData\\', 'ProgramData directory', 0.6),
            (r'.*\\AppData\\Local\\Temp\\', 'Temp directory', 0.5),
            (r'.*\\AppData\\Roaming\\', 'Roaming directory', 0.6),
            (r'.*\\Start Menu\\Programs\\Startup\\', 'Startup directory', 0.8)
        ]
        
        for pattern, location_name, weight in suspicious_locations:
            if re.search(pattern, filepath, re.IGNORECASE):
                findings.append({
                    'type': 'LOCATION_ANOMALY',
                    'description': f"File in sensitive location: {location_name}",
                    'risk_level': 'MEDIUM' if weight < 0.7 else 'HIGH',
                    'confidence': weight,
                    'details': f"File located in {location_name}"
                })
        
        return findings

    def _perform_entropy_analysis(self, filepath: str) -> List[Dict]:
        """Perform entropy analysis to detect packed/encrypted content"""
        findings = []
        
        try:
            entropy = self._calculate_file_entropy(filepath)
            if entropy is None:
                return findings
            
            file_extension = os.path.splitext(filepath)[1].lower()
            expected_entropy = self._get_expected_entropy(file_extension)
            
            # Analyze entropy deviations
            if expected_entropy and abs(entropy - expected_entropy) > 1.5:
                findings.append({
                    'type': 'ENTROPY_ANOMALY',
                    'description': f"Unexpected file entropy: {entropy:.2f}",
                    'risk_level': 'MEDIUM',
                    'confidence': 0.7,
                    'details': f"Expected ~{expected_entropy:.2f}, got {entropy:.2f}"
                })
            
            # Check for high entropy (potential encryption/packing)
            if entropy > self.entropy_threshold:
                findings.append({
                    'type': 'HIGH_ENTROPY',
                    'description': f"High entropy detected: {entropy:.2f}",
                    'risk_level': 'HIGH',
                    'confidence': 0.8,
                    'details': "File may be encrypted or packed"
                })
            
            # Check entropy distribution
            distribution_analysis = self._analyze_entropy_distribution(filepath)
            findings.extend(distribution_analysis)
            
        except Exception as e:
            logger.error(f"Error in entropy analysis: {e}")
            
        return findings

    def _calculate_file_entropy(self, filepath: str) -> Optional[float]:
        """Calculate Shannon entropy of a file"""
        try:
            file_size = os.path.getsize(filepath)
            if file_size == 0:
                return 0.0
            
            # Read file in chunks to handle large files
            chunk_size = min(1024 * 1024, file_size)  # 1MB or file size
            byte_counts = [0] * 256
            
            with open(filepath, 'rb') as f:
                while True:
                    chunk = f.read(chunk_size)
                    if not chunk:
                        break
                    
                    for byte in chunk:
                        byte_counts[byte] += 1
            
            # Calculate entropy
            entropy = 0.0
            for count in byte_counts:
                if count > 0:
                    probability = count / file_size
                    entropy -= probability * math.log2(probability)
            
            return entropy
            
        except Exception as e:
            logger.error(f"Error calculating entropy for {filepath}: {e}")
            return None

    def _get_expected_entropy(self, file_extension: str) -> Optional[float]:
        """Get expected entropy for file type"""
        extension_mapping = {
            '.exe': 'executable',
            '.dll': 'executable',
            '.txt': 'text',
            '.log': 'text',
            '.doc': 'document',
            '.docx': 'document',
            '.pdf': 'document',
            '.jpg': 'image',
            '.png': 'image',
            '.zip': 'compressed',
            '.rar': 'compressed',
            '.7z': 'compressed'
        }
        
        file_type = extension_mapping.get(file_extension, 'unknown')
        return self.entropy_baselines.get(file_type)

    def _analyze_entropy_distribution(self, filepath: str) -> List[Dict]:
        """Analyze entropy distribution across file segments"""
        findings = []
        
        try:
            file_size = os.path.getsize(filepath)
            if file_size < 1024:  # Too small for meaningful distribution
                return findings
            
            segment_size = min(4096, file_size // 10)
            segments = []
            
            with open(filepath, 'rb') as f:
                for segment_start in range(0, file_size, segment_size):
                    f.seek(segment_start)
                    segment_data = f.read(segment_size)
                    
                    if not segment_data:
                        break
                    
                    segment_entropy = self._calculate_data_entropy(segment_data)
                    segments.append(segment_entropy)
            
            if len(segments) > 1:
                # Check for significant entropy variations
                entropy_std = np.std(segments)
                if entropy_std > 1.0:
                    findings.append({
                        'type': 'ENTROPY_VARIATION',
                        'description': "High entropy variation across file segments",
                        'risk_level': 'MEDIUM',
                        'confidence': 0.6,
                        'details': f"Entropy standard deviation: {entropy_std:.2f}"
                    })
                
                # Check for entropy spikes
                max_entropy = max(segments)
                if max_entropy > 7.5:
                    findings.append({
                        'type': 'ENTROPY_SPIKE',
                        'description': "High entropy segment detected",
                        'risk_level': 'HIGH',
                        'confidence': 0.7,
                        'details': f"Maximum segment entropy: {max_entropy:.2f}"
                    })
                    
        except Exception as e:
            logger.error(f"Error analyzing entropy distribution: {e}")
            
        return findings

    def _calculate_data_entropy(self, data: bytes) -> float:
        """Calculate Shannon entropy of data bytes"""
        if not data:
            return 0.0
        
        byte_counts = [0] * 256
        for byte in data:
            byte_counts[byte] += 1
        
        entropy = 0.0
        data_len = len(data)
        for count in byte_counts:
            if count > 0:
                probability = count / data_len
                entropy -= probability * math.log2(probability)
        
        return entropy

    def _perform_behavioral_analysis(self, filepath: str) -> List[Dict]:
        """Perform behavioral pattern analysis"""
        findings = []
        
        try:
            # Read file content for pattern matching
            with open(filepath, 'rb') as f:
                content = f.read(8192)  # Read first 8KB for initial analysis
            
            # Convert to text for string pattern matching
            try:
                text_content = content.decode('utf-8', errors='ignore')
            except:
                text_content = content.decode('latin-1', errors='ignore')
            
            # Analyze behavioral patterns
            for pattern_name, pattern_info in self.behavioral_patterns.items():
                pattern_findings = self._check_behavioral_pattern(
                    text_content, pattern_name, pattern_info
                )
                findings.extend(pattern_findings)
            
            # Additional binary pattern analysis
            binary_findings = self._analyze_binary_patterns(content)
            findings.extend(binary_findings)
            
        except Exception as e:
            logger.error(f"Error in behavioral analysis: {e}")
            
        return findings

    def _check_behavioral_pattern(self, content: str, pattern_name: str, 
                                pattern_info: Dict) -> List[Dict]:
        """Check for specific behavioral patterns"""
        findings = []
        
        try:
            patterns = pattern_info.get('patterns', [])
            weight = pattern_info.get('weight', 0.5)
            category = pattern_info.get('category', ThreatCategory.UNKNOWN)
            
            for pattern in patterns:
                matches = re.findall(pattern, content, re.IGNORECASE)
                if matches:
                    findings.append({
                        'type': 'BEHAVIORAL_PATTERN',
                        'description': f"Behavioral pattern detected: {pattern_name}",
                        'risk_level': 'HIGH' if weight > 0.7 else 'MEDIUM',
                        'confidence': weight,
                        'details': f"Pattern: {pattern}, Matches: {len(matches)}",
                        'category': category.value
                    })
                    break  # One match per pattern type is sufficient
                    
        except Exception as e:
            logger.error(f"Error checking behavioral pattern {pattern_name}: {e}")
            
        return findings

    def _analyze_binary_patterns(self, content: bytes) -> List[Dict]:
        """Analyze binary patterns in file content"""
        findings = []
        
        try:
            # Check for PE header (Windows executable)
            if content.startswith(b'MZ'):
                findings.append({
                    'type': 'BINARY_PATTERN',
                    'description': "Windows executable detected",
                    'risk_level': 'MEDIUM',
                    'confidence': 0.9,
                    'details': "MZ header found"
                })
            
            # Check for ELF header (Linux executable)
            if content.startswith(b'\x7fELF'):
                findings.append({
                    'type': 'BINARY_PATTERN',
                    'description': "Linux executable detected",
                    'risk_level': 'MEDIUM',
                    'confidence': 0.9,
                    'details': "ELF header found"
                })
            
            # Check for script signatures
            script_headers = {
                b'#!/bin/bash': 'Bash script',
                b'#!/bin/sh': 'Shell script',
                b'#!/usr/bin/python': 'Python script',
                b'#!/usr/bin/perl': 'Perl script',
                b'@echo off': 'Batch script',
                b'<?php': 'PHP script'
            }
            
            for header, script_type in script_headers.items():
                if content.startswith(header):
                    findings.append({
                        'type': 'BINARY_PATTERN',
                        'description': f"{script_type} detected",
                        'risk_level': 'LOW',
                        'confidence': 0.8,
                        'details': f"Header: {header.decode('utf-8', errors='ignore')}"
                    })
                    
        except Exception as e:
            logger.error(f"Error analyzing binary patterns: {e}")
            
        return findings

    def _perform_signature_analysis(self, filepath: str) -> List[Dict]:
        """Perform signature-based pattern matching"""
        findings = []
        
        try:
            with open(filepath, 'rb') as f:
                content = f.read(65536)  # Read first 64KB for signature matching
            
            # Convert to text for signature matching
            try:
                text_content = content.decode('utf-8', errors='ignore')
            except:
                text_content = content.decode('latin-1', errors='ignore')
            
            # Check signature patterns
            for signature_name, signature_info in self.signature_patterns.items():
                signature_findings = self._check_signature_pattern(
                    text_content, content, signature_name, signature_info
                )
                findings.extend(signature_findings)
                
        except Exception as e:
            logger.error(f"Error in signature analysis: {e}")
            
        return findings

    def _check_signature_pattern(self, text_content: str, binary_content: bytes,
                               signature_name: str, signature_info: Dict) -> List[Dict]:
        """Check for signature patterns"""
        findings = []
        
        try:
            # Check text patterns
            text_patterns = signature_info.get('text_patterns', [])
            for pattern in text_patterns:
                if pattern in text_content:
                    findings.append({
                        'type': 'SIGNATURE_MATCH',
                        'description': f"Signature detected: {signature_name}",
                        'risk_level': 'HIGH',
                        'confidence': 0.9,
                        'details': f"Text pattern: {pattern}",
                        'signature': signature_name
                    })
                    break
            
            # Check hex patterns (simplified)
            hex_patterns = signature_info.get('hex_patterns', [])
            for hex_pattern in hex_patterns:
                # Convert hex pattern to bytes (simplified)
                try:
                    pattern_bytes = bytes.fromhex(hex_pattern.replace(' ', ''))
                    if pattern_bytes in binary_content:
                        findings.append({
                            'type': 'SIGNATURE_MATCH',
                            'description': f"Signature detected: {signature_name}",
                            'risk_level': 'HIGH',
                            'confidence': 0.9,
                            'details': f"Hex pattern: {hex_pattern}",
                            'signature': signature_name
                        })
                        break
                except ValueError:
                    continue
                    
        except Exception as e:
            logger.error(f"Error checking signature pattern {signature_name}: {e}")
            
        return findings

    def _perform_ml_analysis(self, filepath: str) -> List[Dict]:
        """Perform machine learning-based analysis"""
        findings = []
        
        try:
            if not self.ml_enabled or self.anomaly_detector is None:
                return findings
            
            # Extract features for ML analysis
            features = self._extract_ml_features(filepath)
            if features is None:
                return findings
            
            # Convert to numpy array
            feature_array = np.array([features])
            
            # Predict anomaly score
            anomaly_score = self.anomaly_detector.decision_function(feature_array)[0]
            is_anomaly = self.anomaly_detector.predict(feature_array)[0] == -1
            
            if is_anomaly:
                findings.append({
                    'type': 'ML_ANOMALY',
                    'description': "Machine learning anomaly detected",
                    'risk_level': 'HIGH',
                    'confidence': min(0.9, abs(anomaly_score)),
                    'details': f"Anomaly score: {anomaly_score:.3f}",
                    'ml_confidence': abs(anomaly_score)
                })
            
            # Cluster analysis
            cluster_findings = self._perform_cluster_analysis(features)
            findings.extend(cluster_findings)
            
        except Exception as e:
            logger.error(f"Error in ML analysis: {e}")
            
        return findings

    def _extract_ml_features(self, filepath: str) -> Optional[List[float]]:
        """Extract features for machine learning analysis"""
        try:
            features = []
            
            # Basic file features
            file_size = os.path.getsize(filepath)
            features.append(math.log(file_size + 1))  # Log of file size
            
            # Entropy feature
            entropy = self._calculate_file_entropy(filepath)
            if entropy is not None:
                features.append(entropy)
            else:
                features.append(0.0)
            
            # File type features
            filename = os.path.basename(filepath).lower()
            extension = os.path.splitext(filepath)[1].lower()
            
            # Binary features for file types
            file_type_features = [
                1 if extension == '.exe' else 0,
                1 if extension == '.dll' else 0,
                1 if extension == '.scr' else 0,
                1 if any(ext in filename for ext in ['.exe', '.dll', '.sys']) else 0,
                1 if any(script_ext in extension for script_ext in ['.bat', '.cmd', '.ps1', '.vbs', '.js']) else 0
            ]
            features.extend(file_type_features)
            
            # Read first few bytes for additional features
            with open(filepath, 'rb') as f:
                first_bytes = f.read(256)
            
            if first_bytes:
                # Byte distribution features
                byte_counts = [0] * 16  # 16 bins for byte values
                for byte in first_bytes:
                    bin_index = byte // 16
                    byte_counts[bin_index] += 1
                
                # Normalize and add to features
                total_bytes = len(first_bytes)
                byte_features = [count / total_bytes for count in byte_counts]
                features.extend(byte_features)
            
            return features
            
        except Exception as e:
            logger.error(f"Error extracting ML features: {e}")
            return None

    def _perform_cluster_analysis(self, features: List[float]) -> List[Dict]:
        """Perform cluster analysis on features"""
        findings = []
        
        try:
            # This would use pre-trained clustering models
            # For now, we'll use simple threshold-based clustering
            
            feature_array = np.array([features])
            
            # Simple outlier detection based on feature statistics
            if hasattr(self, 'feature_vectors') and len(self.feature_vectors) > 10:
                # Calculate distance from centroid
                centroid = np.mean(self.feature_vectors, axis=0)
                distance = np.linalg.norm(feature_array - centroid)
                
                # If this is significantly different from average distance
                avg_distance = np.mean([np.linalg.norm(vec - centroid) 
                                      for vec in self.feature_vectors])
                
                if distance > avg_distance * 2:
                    findings.append({
                        'type': 'CLUSTER_OUTLIER',
                        'description': "File is statistical outlier",
                        'risk_level': 'MEDIUM',
                        'confidence': 0.7,
                        'details': f"Distance from centroid: {distance:.3f} (avg: {avg_distance:.3f})"
                    })
            
            # Add to feature vectors for future analysis
            if not hasattr(self, 'feature_vectors'):
                self.feature_vectors = []
            self.feature_vectors.append(features)
            
            # Keep feature vectors manageable
            if len(self.feature_vectors) > 10000:
                self.feature_vectors = self.feature_vectors[-5000:]
                
        except Exception as e:
            logger.error(f"Error in cluster analysis: {e}")
            
        return findings

    def _calculate_risk_score(self, findings: List[Dict]) -> float:
        """Calculate overall risk score from findings"""
        if not findings:
            return 0.0
        
        total_score = 0.0
        max_possible_score = 0.0
        
        for finding in findings:
            confidence = finding.get('confidence', 0.5)
            risk_level = finding.get('risk_level', 'LOW')
            
            # Convert risk level to weight
            risk_weights = {
                'LOW': 0.3,
                'MEDIUM': 0.6,
                'HIGH': 0.9,
                'CRITICAL': 1.0
            }
            
            weight = risk_weights.get(risk_level, 0.5)
            score = confidence * weight
            
            total_score += score
            max_possible_score += weight
        
        if max_possible_score == 0:
            return 0.0
        
        # Normalize to 0-1 range
        normalized_score = total_score / max_possible_score
        
        # Apply non-linear scaling to emphasize high scores
        scaled_score = normalized_score ** 0.7
        
        return min(1.0, scaled_score)

    def _determine_threat_level(self, risk_score: float) -> str:
        """Determine threat level based on risk score"""
        if risk_score >= 0.8:
            return 'CRITICAL'
        elif risk_score >= 0.6:
            return 'HIGH'
        elif risk_score >= 0.4:
            return 'MEDIUM'
        elif risk_score >= 0.2:
            return 'LOW'
        else:
            return 'SAFE'

    def _create_analysis_result(self, threat_level: str, risk_score: float,
                              findings: List[Dict], summary: str) -> Dict:
        """Create standardized analysis result"""
        return {
            'threat_level': threat_level,
            'risk_score': risk_score,
            'findings_count': len(findings),
            'findings': findings,
            'summary': summary,
            'timestamp': datetime.now().isoformat(),
            'analyzer_version': '2.1.0'
        }

    def _get_file_cache_key(self, filepath: str) -> str:
        """Generate cache key for file analysis"""
        try:
            file_stat = os.stat(filepath)
            key_data = f"{filepath}:{file_stat.st_size}:{file_stat.st_mtime}"
            return hashlib.md5(key_data.encode()).hexdigest()
        except:
            return hashlib.md5(filepath.encode()).hexdigest()

    def _get_cached_analysis(self, cache_key: str) -> Optional[Dict]:
        """Get cached analysis result"""
        if cache_key in self.analysis_cache:
            cached_data = self.analysis_cache[cache_key]
            cache_time = datetime.fromisoformat(cached_data['cache_timestamp'])
            
            if datetime.now() - cache_time < self.cache_expiry:
                return cached_data['result']
            else:
                # Remove expired cache entry
                del self.analysis_cache[cache_key]
        
        return None

    def _cache_analysis(self, cache_key: str, result: Dict):
        """Cache analysis result"""
        if len(self.analysis_cache) >= self.cache_max_size:
            # Remove oldest entry (FIFO)
            oldest_key = next(iter(self.analysis_cache))
            del self.analysis_cache[oldest_key]
        
        self.analysis_cache[cache_key] = {
            'result': result,
            'cache_timestamp': datetime.now().isoformat()
        }

    def _update_analysis_statistics(self, start_time: float, findings_count: int):
        """Update analysis statistics"""
        analysis_time = time.time() - start_time
        
        self.analysis_statistics['files_analyzed'] += 1
        self.analysis_statistics['analysis_time_total'] += analysis_time
        
        if findings_count > 0:
            self.analysis_statistics['threats_detected'] += 1

    # Public API Methods
    def get_analysis_statistics(self) -> Dict:
        """Get analysis statistics"""
        stats = self.analysis_statistics.copy()
        
        if stats['files_analyzed'] > 0:
            stats['average_analysis_time'] = (
                stats['analysis_time_total'] / stats['files_analyzed']
            )
            stats['threat_detection_rate'] = (
                stats['threats_detected'] / stats['files_analyzed']
            )
        else:
            stats['average_analysis_time'] = 0
            stats['threat_detection_rate'] = 0
        
        stats['cache_size'] = len(self.analysis_cache)
        stats['ml_enabled'] = self.ml_enabled
        
        return stats

    def train_models(self, training_data: List[Dict]) -> bool:
        """Train machine learning models with new data"""
        try:
            if not self.ml_enabled:
                return False
            
            # Extract features from training data
            features = []
            labels = []
            
            for data_point in training_data:
                filepath = data_point.get('filepath')
                is_malicious = data_point.get('is_malicious', False)
                
                if filepath and os.path.exists(filepath):
                    file_features = self._extract_ml_features(filepath)
                    if file_features:
                        features.append(file_features)
                        labels.append(-1 if is_malicious else 1)
            
            if len(features) < 10:
                logger.warning("Insufficient training data")
                return False
            
            # Train anomaly detector
            self.anomaly_detector.fit(features)
            
            # Update feature vectors
            self.feature_vectors = features
            
            logger.info(f"Trained ML models with {len(features)} samples")
            return True
            
        except Exception as e:
            logger.error(f"Error training models: {e}")
            return False

    def export_analysis_report(self, results: List[Dict], format: str = 'json') -> str:
        """Export analysis results in specified format"""
        try:
            report = {
                'timestamp': datetime.now().isoformat(),
                'analyzer_version': '2.1.0',
                'summary': {
                    'total_files': len(results),
                    'threats_detected': sum(1 for r in results if r['threat_level'] != 'SAFE'),
                    'average_risk_score': np.mean([r['risk_score'] for r in results])
                },
                'detailed_results': results
            }
            
            if format.lower() == 'json':
                return json.dumps(report, indent=2)
            elif format.lower() == 'csv':
                return self._export_results_csv(report)
            else:
                return json.dumps(report, indent=2)
                
        except Exception as e:
            logger.error(f"Error exporting analysis report: {e}")
            return ""

    def _export_results_csv(self, report: Dict) -> str:
        """Export results as CSV"""
        csv_lines = []
        
        # Header
        csv_lines.append("File,Threat Level,Risk Score,Findings Count,Summary")
        
        # Data rows
        for result in report.get('detailed_results', []):
            csv_lines.append(
                f"\"{result.get('filepath', 'Unknown')}\","
                f"\"{result.get('threat_level', 'UNKNOWN')}\","
                f"{result.get('risk_score', 0):.3f},"
                f"{result.get('findings_count', 0)},"
                f"\"{result.get('summary', '')}\""
            )
        
        return "\n".join(csv_lines)

    def cleanup(self):
        """Cleanup resources"""
        try:
            # Save ML models if trained
            if self.ml_enabled and hasattr(self, 'anomaly_detector'):
                models_dir = 'data/ml_models'
                os.makedirs(models_dir, exist_ok=True)
                
                model_path = os.path.join(models_dir, 'anomaly_detector.pkl')
                with open(model_path, 'wb') as f:
                    pickle.dump(self.anomaly_detector, f)
                
                logger.info("Saved ML models")
            
            # Clear cache
            self.analysis_cache.clear()
            
            logger.info("Heuristic Analyzer cleanup completed")
            
        except Exception as e:
            logger.error(f"Error during Heuristic Analyzer cleanup: {e}")

# Singleton instance
heuristic_analyzer_instance = AdvancedHeuristicAnalyzer()

def get_heuristic_analyzer() -> AdvancedHeuristicAnalyzer:
    """Get the heuristic analyzer instance"""
    return heuristic_analyzer_instance