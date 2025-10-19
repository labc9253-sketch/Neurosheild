#!/usr/bin/env python3
"""
Advanced Behavior Monitor - Real-time System Behavior Analysis and Anomaly Detection
Features: Process monitoring, network activity tracking, file system watcher, and behavioral analytics
"""

import os
import time
import threading
import psutil
import json
import logging
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Set, Any
from collections import defaultdict, deque
import hashlib
import re
import platform
import subprocess
from pathlib import Path
import sqlite3
from enum import Enum

# Configure logging
logger = logging.getLogger(__name__)

class BehaviorType(Enum):
    PROCESS_CREATION = "process_creation"
    FILE_ACCESS = "file_access"
    NETWORK_CONNECTION = "network_connection"
    REGISTRY_MODIFICATION = "registry_modification"
    SYSTEM_CALL = "system_call"
    MEMORY_ALLOCATION = "memory_allocation"
    PRIVILEGE_ESCALATION = "privilege_escalation"

class ThreatLevel(Enum):
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

class AdvancedBehaviorMonitor:
    """
    Advanced behavior monitoring system with real-time anomaly detection
    """
    
    def __init__(self):
        self.enabled = True
        self.monitoring_active = False
        self.behavior_history = defaultdict(deque)
        self.suspicious_patterns = {}
        self.process_whitelist = set()
        self.network_whitelist = set()
        self.anomaly_threshold = 0.8
        self.monitor_thread = None
        self.file_watcher = None
        
        # Statistics
        self.stats = {
            'processes_monitored': 0,
            'network_connections': 0,
            'file_operations': 0,
            'anomalies_detected': 0,
            'false_positives': 0
        }
        
        # Behavioral baselines
        self.behavior_baselines = {}
        self.learning_mode = True
        self.baseline_period = 3600  # 1 hour
        
        # Initialize components
        self._load_suspicious_patterns()
        self._load_whitelists()
        self._initialize_database()
        self._establish_baselines()
        
        logger.info("Advanced Behavior Monitor initialized")

    def _load_suspicious_patterns(self):
        """Load suspicious behavioral patterns"""
        self.suspicious_patterns = {
            'process_patterns': [
                # Process injection patterns
                (r'svchost\.exe.*-k', 'Suspicious svchost parameters', ThreatLevel.HIGH),
                (r'powershell.*-EncodedCommand', 'Encoded PowerShell command', ThreatLevel.HIGH),
                (r'cmd\.exe.*/c.*echo', 'Suspicious command execution', ThreatLevel.MEDIUM),
                (r'wscript\.exe.*\.vbs', 'VBScript execution', ThreatLevel.MEDIUM),
                (r'rundll32\.exe.*\.dll', 'DLL execution via rundll32', ThreatLevel.HIGH),
                (r'mshta\.exe.*\.hta', 'HTML Application execution', ThreatLevel.HIGH),
                (r'regsvr32\.exe.*\.scrobj', 'Scriptlet registration', ThreatLevel.HIGH),
            ],
            
            'network_patterns': [
                # Suspicious network patterns
                (r'192\.168\.\d+\.\d+', 'Internal network communication', ThreatLevel.LOW),
                (r'10\.\d+\.\d+\.\d+', 'Private network range', ThreatLevel.LOW),
                (r'172\.(1[6-9]|2[0-9]|3[0-1])\.\d+\.\d+', 'Private network range', ThreatLevel.LOW),
                (r'\d+\.\d+\.\d+\.\d+:\d+', 'Raw IP address with port', ThreatLevel.MEDIUM),
                (r'tcp.*445', 'SMB port access', ThreatLevel.MEDIUM),
                (r'tcp.*3389', 'RDP port access', ThreatLevel.MEDIUM),
                (r'tcp.*22', 'SSH port access', ThreatLevel.LOW),
            ],
            
            'file_patterns': [
                # Suspicious file operations
                (r'.*\.exe\.tmp$', 'Executable with temp extension', ThreatLevel.HIGH),
                (r'.*\.dll\.tmp$', 'DLL with temp extension', ThreatLevel.HIGH),
                (r'.*\\Temp\\.*\.exe$', 'Executable in temp directory', ThreatLevel.MEDIUM),
                (r'.*\\AppData\\Roaming\\.*\.exe$', 'Executable in roaming', ThreatLevel.MEDIUM),
                (r'.*\\Windows\\System32\\.*\.tmp$', 'Temp file in system32', ThreatLevel.HIGH),
                (r'.*desktop\.ini$', 'Desktop.ini modification', ThreatLevel.LOW),
                (r'.*thumbs\.db$', 'Thumbs.db access', ThreatLevel.LOW),
            ]
        }

    def _load_whitelists(self):
        """Load whitelisted processes and network connections"""
        try:
            # System processes whitelist
            self.process_whitelist = {
                'svchost.exe', 'explorer.exe', 'winlogon.exe', 'csrss.exe',
                'services.exe', 'lsass.exe', 'smss.exe', 'System',
                'spoolsv.exe', 'taskhost.exe', 'dwm.exe', 'ctfmon.exe'
            }
            
            # Common network connections whitelist
            self.network_whitelist = {
                'microsoft.com', 'windows.com', 'google.com', 'mozilla.org',
                'apple.com', 'adobe.com', 'microsoftonline.com'
            }
            
        except Exception as e:
            logger.error(f"Error loading whitelists: {e}")

    def _initialize_database(self):
        """Initialize behavior monitoring database"""
        try:
            self.db_conn = sqlite3.connect('data/behavior_monitor.db', check_same_thread=False)
            cursor = self.db_conn.cursor()
            
            # Create behavior events table
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS behavior_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_type TEXT NOT NULL,
                    process_name TEXT,
                    process_id INTEGER,
                    command_line TEXT,
                    file_path TEXT,
                    network_destination TEXT,
                    network_port INTEGER,
                    threat_level TEXT,
                    confidence REAL,
                    description TEXT,
                    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                    action_taken TEXT,
                    resolved BOOLEAN DEFAULT FALSE
                )
            ''')
            
            # Create process baselines table
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS process_baselines (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    process_name TEXT NOT NULL,
                    avg_cpu_usage REAL,
                    avg_memory_usage REAL,
                    avg_network_usage REAL,
                    common_parents TEXT,
                    typical_arguments TEXT,
                    sample_count INTEGER DEFAULT 0,
                    last_updated DATETIME DEFAULT CURRENT_TIMESTAMP
                )
            ''')
            
            # Create anomaly patterns table
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS anomaly_patterns (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    pattern_type TEXT NOT NULL,
                    pattern_data TEXT NOT NULL,
                    threat_level TEXT,
                    description TEXT,
                    detection_count INTEGER DEFAULT 0,
                    last_detected DATETIME
                )
            ''')
            
            self.db_conn.commit()
            logger.info("Behavior monitor database initialized")
            
        except Exception as e:
            logger.error(f"Error initializing database: {e}")

    def _establish_baselines(self):
        """Establish behavioral baselines for normal system operation"""
        try:
            # Monitor system for baseline period
            if self.learning_mode:
                logger.info("Establishing behavioral baselines...")
                self._collect_baseline_data()
                
        except Exception as e:
            logger.error(f"Error establishing baselines: {e}")

    def _collect_baseline_data(self):
        """Collect baseline data for normal system behavior"""
        baseline_data = {
            'process_creation': defaultdict(list),
            'network_connections': defaultdict(list),
            'file_operations': defaultdict(list),
            'system_calls': defaultdict(list)
        }
        
        # Collect data for baseline period
        start_time = time.time()
        while time.time() - start_time < self.baseline_period and self.learning_mode:
            try:
                # Monitor processes
                self._monitor_processes_baseline(baseline_data)
                
                # Monitor network
                self._monitor_network_baseline(baseline_data)
                
                # Monitor file system
                self._monitor_filesystem_baseline(baseline_data)
                
                time.sleep(5)  # Sample every 5 seconds
                
            except Exception as e:
                logger.error(f"Error collecting baseline data: {e}")
                time.sleep(10)
        
        # Calculate baselines from collected data
        self._calculate_baselines(baseline_data)
        logger.info("Behavioral baselines established")

    def _monitor_processes_baseline(self, baseline_data: Dict):
        """Monitor processes for baseline establishment"""
        try:
            for proc in psutil.process_iter(['pid', 'name', 'cpu_percent', 'memory_percent', 'cmdline']):
                try:
                    process_info = proc.info
                    process_name = process_info['name'].lower()
                    
                    # Skip system processes
                    if process_name in self.process_whitelist:
                        continue
                    
                    baseline_data['process_creation'][process_name].append({
                        'cpu_usage': process_info['cpu_percent'],
                        'memory_usage': process_info['memory_percent'],
                        'command_line': ' '.join(process_info['cmdline']) if process_info['cmdline'] else '',
                        'timestamp': datetime.now()
                    })
                    
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    continue
                    
        except Exception as e:
            logger.error(f"Error monitoring processes baseline: {e}")

    def _monitor_network_baseline(self, baseline_data: Dict):
        """Monitor network connections for baseline establishment"""
        try:
            connections = psutil.net_connections()
            for conn in connections:
                if conn.status == 'ESTABLISHED' and conn.raddr:
                    dest_ip = conn.raddr.ip
                    dest_port = conn.raddr.port
                    
                    # Get process info
                    try:
                        process = psutil.Process(conn.pid)
                        process_name = process.name().lower()
                    except:
                        process_name = 'unknown'
                    
                    baseline_data['network_connections'][process_name].append({
                        'destination': dest_ip,
                        'port': dest_port,
                        'protocol': conn.type,
                        'timestamp': datetime.now()
                    })
                    
        except Exception as e:
            logger.error(f"Error monitoring network baseline: {e}")

    def _monitor_filesystem_baseline(self, baseline_data: Dict):
        """Monitor file system operations for baseline establishment"""
        # This would typically use platform-specific file system watchers
        # For now, we'll monitor common system directories
        try:
            watch_dirs = [
                os.path.expanduser("~"),
                "C:\\Windows\\System32" if platform.system() == "Windows" else "/usr/bin",
                "C:\\Program Files" if platform.system() == "Windows" else "/usr/local/bin"
            ]
            
            for watch_dir in watch_dirs:
                if os.path.exists(watch_dir):
                    # Sample directory contents
                    try:
                        for root, dirs, files in os.walk(watch_dir):
                            for file in files[:10]:  # Limit for performance
                                file_path = os.path.join(root, file)
                                file_stat = os.stat(file_path)
                                
                                baseline_data['file_operations'][watch_dir].append({
                                    'file_path': file_path,
                                    'size': file_stat.st_size,
                                    'modified': file_stat.st_mtime,
                                    'timestamp': datetime.now()
                                })
                            break  # Only first level
                    except (PermissionError, OSError):
                        continue
                        
        except Exception as e:
            logger.error(f"Error monitoring filesystem baseline: {e}")

    def _calculate_baselines(self, baseline_data: Dict):
        """Calculate behavioral baselines from collected data"""
        try:
            # Process baselines
            for process_name, samples in baseline_data['process_creation'].items():
                if len(samples) > 5:  # Minimum samples for meaningful baseline
                    cpu_usage = [s['cpu_usage'] for s in samples]
                    memory_usage = [s['memory_usage'] for s in samples]
                    
                    self.behavior_baselines[process_name] = {
                        'avg_cpu': sum(cpu_usage) / len(cpu_usage),
                        'avg_memory': sum(memory_usage) / len(memory_usage),
                        'max_cpu': max(cpu_usage),
                        'max_memory': max(memory_usage),
                        'sample_count': len(samples)
                    }
            
            # Network baselines
            for process_name, connections in baseline_data['network_connections'].items():
                if len(connections) > 3:
                    unique_destinations = set(conn['destination'] for conn in connections)
                    common_ports = [conn['port'] for conn in connections]
                    
                    self.behavior_baselines[f"network_{process_name}"] = {
                        'common_destinations': list(unique_destinations),
                        'common_ports': common_ports,
                        'connection_count': len(connections)
                    }
            
            logger.info(f"Calculated baselines for {len(self.behavior_baselines)} entities")
            
        except Exception as e:
            logger.error(f"Error calculating baselines: {e}")

    def start_monitoring(self):
        """Start continuous behavior monitoring"""
        if self.monitoring_active:
            logger.warning("Behavior monitoring is already active")
            return
        
        self.monitoring_active = True
        self.monitor_thread = threading.Thread(target=self._monitoring_loop, daemon=True)
        self.monitor_thread.start()
        logger.info("Behavior monitoring started")

    def stop_monitoring(self):
        """Stop behavior monitoring"""
        self.monitoring_active = False
        if self.monitor_thread:
            self.monitor_thread.join(timeout=5)
        logger.info("Behavior monitoring stopped")

    def _monitoring_loop(self):
        """Main behavior monitoring loop"""
        logger.info("Starting behavior monitoring loop")
        
        while self.monitoring_active:
            try:
                # Monitor processes
                self._monitor_processes()
                
                # Monitor network connections
                self._monitor_network_connections()
                
                # Monitor file system
                self._monitor_file_system()
                
                # Monitor system calls (platform-specific)
                self._monitor_system_calls()
                
                # Clean up old data
                self._cleanup_old_data()
                
                time.sleep(2)  # Monitoring interval
                
            except Exception as e:
                logger.error(f"Error in monitoring loop: {e}")
                time.sleep(10)

    def _monitor_processes(self):
        """Monitor running processes for suspicious behavior"""
        try:
            for proc in psutil.process_iter(['pid', 'name', 'cpu_percent', 'memory_percent', 'cmdline', 'create_time', 'ppid']):
                try:
                    process_info = proc.info
                    process_name = process_info['name'].lower()
                    process_pid = process_info['pid']
                    command_line = ' '.join(process_info['cmdline']) if process_info['cmdline'] else ''
                    
                    # Skip whitelisted processes
                    if process_name in self.process_whitelist:
                        continue
                    
                    # Check for suspicious patterns
                    suspicious_found = self._check_process_suspicious(process_name, command_line, process_pid)
                    
                    if suspicious_found:
                        self._handle_suspicious_process(process_info, suspicious_found)
                    
                    # Check for behavioral anomalies
                    if process_name in self.behavior_baselines:
                        anomaly_detected = self._check_process_anomaly(process_info)
                        if anomaly_detected:
                            self._handle_process_anomaly(process_info, anomaly_detected)
                    
                    self.stats['processes_monitored'] += 1
                    
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    continue
                    
        except Exception as e:
            logger.error(f"Error monitoring processes: {e}")

    def _check_process_suspicious(self, process_name: str, command_line: str, pid: int) -> Optional[Dict]:
        """Check process for suspicious patterns"""
        for pattern, description, threat_level in self.suspicious_patterns['process_patterns']:
            if re.search(pattern, command_line, re.IGNORECASE):
                return {
                    'pattern': pattern,
                    'description': description,
                    'threat_level': threat_level,
                    'confidence': 0.85
                }
        
        # Check for unknown processes
        if process_name not in self.behavior_baselines and len(process_name) > 0:
            return {
                'pattern': 'UNKNOWN_PROCESS',
                'description': f'Unknown process: {process_name}',
                'threat_level': ThreatLevel.MEDIUM,
                'confidence': 0.6
            }
        
        return None

    def _check_process_anomaly(self, process_info: Dict) -> Optional[Dict]:
        """Check process for behavioral anomalies"""
        process_name = process_info['name'].lower()
        baseline = self.behavior_baselines[process_name]
        
        anomalies = []
        
        # Check CPU usage anomaly
        current_cpu = process_info['cpu_percent']
        if current_cpu > baseline['avg_cpu'] * 3:  # 3x average
            anomalies.append({
                'type': 'HIGH_CPU_USAGE',
                'description': f'CPU usage {current_cpu}% vs baseline {baseline["avg_cpu"]:.1f}%',
                'deviation': current_cpu / baseline['avg_cpu']
            })
        
        # Check memory usage anomaly
        current_memory = process_info['memory_percent']
        if current_memory > baseline['avg_memory'] * 2:  # 2x average
            anomalies.append({
                'type': 'HIGH_MEMORY_USAGE',
                'description': f'Memory usage {current_memory}% vs baseline {baseline["avg_memory"]:.1f}%',
                'deviation': current_memory / baseline['avg_memory']
            })
        
        if anomalies:
            return {
                'anomalies': anomalies,
                'threat_level': ThreatLevel.MEDIUM,
                'confidence': min(0.9, max(0.3, max(a['deviation'] for a in anomalies) / 10))
            }
        
        return None

    def _handle_suspicious_process(self, process_info: Dict, suspicious_data: Dict):
        """Handle suspicious process detection"""
        event_data = {
            'event_type': BehaviorType.PROCESS_CREATION.value,
            'process_name': process_info['name'],
            'process_id': process_info['pid'],
            'command_line': ' '.join(process_info['cmdline']) if process_info['cmdline'] else '',
            'threat_level': suspicious_data['threat_level'].name,
            'confidence': suspicious_data['confidence'],
            'description': suspicious_data['description'],
            'action_taken': 'monitored'
        }
        
        self._log_behavior_event(event_data)
        self.stats['anomalies_detected'] += 1
        
        # Take action based on threat level
        if suspicious_data['threat_level'] in [ThreatLevel.HIGH, ThreatLevel.CRITICAL]:
            self._take_process_action(process_info, suspicious_data)

    def _handle_process_anomaly(self, process_info: Dict, anomaly_data: Dict):
        """Handle process anomaly detection"""
        event_data = {
            'event_type': BehaviorType.PROCESS_CREATION.value,
            'process_name': process_info['name'],
            'process_id': process_info['pid'],
            'threat_level': anomaly_data['threat_level'].name,
            'confidence': anomaly_data['confidence'],
            'description': f"Behavioral anomaly: {', '.join(a['type'] for a in anomaly_data['anomalies'])}",
            'action_taken': 'analyzed'
        }
        
        self._log_behavior_event(event_data)
        self.stats['anomalies_detected'] += 1

    def _take_process_action(self, process_info: Dict, suspicious_data: Dict):
        """Take action on suspicious process"""
        try:
            process = psutil.Process(process_info['pid'])
            
            if suspicious_data['threat_level'] == ThreatLevel.CRITICAL:
                # Terminate critical threats
                process.terminate()
                action = 'terminated'
                logger.warning(f"Terminated suspicious process: {process_info['name']} (PID: {process_info['pid']})")
            else:
                # Suspend high threat processes
                process.suspend()
                action = 'suspended'
                logger.warning(f"Suspended suspicious process: {process_info['name']} (PID: {process_info['pid']})")
            
            # Update event with action taken
            self._update_behavior_event(process_info['pid'], action)
            
        except Exception as e:
            logger.error(f"Error taking action on process {process_info['pid']}: {e}")

    def _monitor_network_connections(self):
        """Monitor network connections for suspicious activity"""
        try:
            connections = psutil.net_connections()
            for conn in connections:
                if conn.status == 'ESTABLISHED' and conn.raddr:
                    dest_ip = conn.raddr.ip
                    dest_port = conn.raddr.port
                    
                    try:
                        process = psutil.Process(conn.pid)
                        process_name = process.name().lower()
                    except:
                        process_name = 'unknown'
                    
                    # Check for suspicious network patterns
                    suspicious_found = self._check_network_suspicious(process_name, dest_ip, dest_port)
                    
                    if suspicious_found:
                        self._handle_suspicious_network(conn, process_name, suspicious_found)
                    
                    self.stats['network_connections'] += 1
                    
        except Exception as e:
            logger.error(f"Error monitoring network: {e}")

    def _check_network_suspicious(self, process_name: str, dest_ip: str, dest_port: int) -> Optional[Dict]:
        """Check network connection for suspicious patterns"""
        connection_str = f"{process_name} -> {dest_ip}:{dest_port}"
        
        for pattern, description, threat_level in self.suspicious_patterns['network_patterns']:
            if re.search(pattern, connection_str, re.IGNORECASE):
                return {
                    'pattern': pattern,
                    'description': description,
                    'threat_level': threat_level,
                    'confidence': 0.8
                }
        
        # Check for connections to unknown destinations
        if not any(domain in dest_ip for domain in self.network_whitelist) and not dest_ip.startswith('127.'):
            return {
                'pattern': 'UNKNOWN_DESTINATION',
                'description': f'Connection to unknown destination: {dest_ip}:{dest_port}',
                'threat_level': ThreatLevel.MEDIUM,
                'confidence': 0.5
            }
        
        return None

    def _handle_suspicious_network(self, connection, process_name: str, suspicious_data: Dict):
        """Handle suspicious network connection"""
        event_data = {
            'event_type': BehaviorType.NETWORK_CONNECTION.value,
            'process_name': process_name,
            'process_id': connection.pid,
            'network_destination': f"{connection.raddr.ip}:{connection.raddr.port}",
            'network_port': connection.raddr.port,
            'threat_level': suspicious_data['threat_level'].name,
            'confidence': suspicious_data['confidence'],
            'description': suspicious_data['description'],
            'action_taken': 'logged'
        }
        
        self._log_behavior_event(event_data)
        self.stats['anomalies_detected'] += 1

    def _monitor_file_system(self):
        """Monitor file system for suspicious operations"""
        try:
            # Monitor recent file modifications in sensitive directories
            sensitive_dirs = [
                "C:\\Windows\\System32",
                "C:\\Program Files",
                "C:\\Users\\All Users",
                os.path.expanduser("~\\AppData\\Roaming")
            ]
            
            for directory in sensitive_dirs:
                if os.path.exists(directory):
                    try:
                        # Check for recently modified executables
                        for root, dirs, files in os.walk(directory):
                            for file in files:
                                if file.lower().endswith(('.exe', '.dll', '.bat', '.ps1')):
                                    file_path = os.path.join(root, file)
                                    file_stat = os.stat(file_path)
                                    
                                    # Check if modified recently (last 5 minutes)
                                    if time.time() - file_stat.st_mtime < 300:
                                        suspicious_found = self._check_file_suspicious(file_path)
                                        if suspicious_found:
                                            self._handle_suspicious_file(file_path, suspicious_found)
                            
                            break  # Only first level for performance
                            
                    except (PermissionError, OSError):
                        continue
                        
        except Exception as e:
            logger.error(f"Error monitoring file system: {e}")

    def _check_file_suspicious(self, file_path: str) -> Optional[Dict]:
        """Check file for suspicious patterns"""
        filename = os.path.basename(file_path).lower()
        
        for pattern, description, threat_level in self.suspicious_patterns['file_patterns']:
            if re.search(pattern, file_path, re.IGNORECASE):
                return {
                    'pattern': pattern,
                    'description': description,
                    'threat_level': threat_level,
                    'confidence': 0.7
                }
        
        return None

    def _handle_suspicious_file(self, file_path: str, suspicious_data: Dict):
        """Handle suspicious file operation"""
        event_data = {
            'event_type': BehaviorType.FILE_ACCESS.value,
            'file_path': file_path,
            'threat_level': suspicious_data['threat_level'].name,
            'confidence': suspicious_data['confidence'],
            'description': suspicious_data['description'],
            'action_taken': 'analyzed'
        }
        
        self._log_behavior_event(event_data)
        self.stats['file_operations'] += 1
        self.stats['anomalies_detected'] += 1

    def _monitor_system_calls(self):
        """Monitor system calls (platform-specific implementation)"""
        # This would use platform-specific APIs
        # Windows: ETW (Event Tracing for Windows)
        # Linux: auditd or ptrace
        # macOS: Endpoint Security Framework
        
        # Placeholder for system call monitoring
        pass

    def _log_behavior_event(self, event_data: Dict):
        """Log behavior event to database"""
        try:
            cursor = self.db_conn.cursor()
            cursor.execute('''
                INSERT INTO behavior_events 
                (event_type, process_name, process_id, command_line, file_path, 
                 network_destination, network_port, threat_level, confidence, 
                 description, action_taken)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''', (
                event_data['event_type'],
                event_data.get('process_name'),
                event_data.get('process_id'),
                event_data.get('command_line'),
                event_data.get('file_path'),
                event_data.get('network_destination'),
                event_data.get('network_port'),
                event_data.get('threat_level'),
                event_data.get('confidence', 0.5),
                event_data.get('description'),
                event_data.get('action_taken', 'logged')
            ))
            
            self.db_conn.commit()
            
        except Exception as e:
            logger.error(f"Error logging behavior event: {e}")

    def _update_behavior_event(self, process_id: int, action_taken: str):
        """Update behavior event with action taken"""
        try:
            cursor = self.db_conn.cursor()
            cursor.execute('''
                UPDATE behavior_events 
                SET action_taken = ?
                WHERE process_id = ? AND resolved = FALSE
            ''', (action_taken, process_id))
            
            self.db_conn.commit()
            
        except Exception as e:
            logger.error(f"Error updating behavior event: {e}")

    def _cleanup_old_data(self):
        """Clean up old behavior data"""
        try:
            cursor = self.db_conn.cursor()
            
            # Delete events older than 30 days
            cursor.execute("DELETE FROM behavior_events WHERE timestamp < datetime('now', '-30 days')")
            
            # Delete old baselines
            cursor.execute("DELETE FROM process_baselines WHERE last_updated < datetime('now', '-7 days')")
            
            self.db_conn.commit()
            
        except Exception as e:
            logger.error(f"Error cleaning up old data: {e}")

    def analyze_behavior(self, filepath: str) -> Dict:
        """Analyze file behavior in sandboxed environment"""
        try:
            # Simulate behavioral analysis
            # In a real implementation, this would execute in a sandbox
            
            analysis_result = {
                'suspicious': False,
                'suspicious_behavior': [],
                'risk_score': 0,
                'description': 'Behavior analysis completed',
                'file_access': [],
                'network_activity': [],
                'process_creation': []
            }
            
            # Check file type and location
            filename = os.path.basename(filepath).lower()
            
            # Suspicious behaviors based on file characteristics
            if filename.endswith('.exe'):
                analysis_result['process_creation'].append('Executable file')
                analysis_result['risk_score'] += 20
            
            if 'temp' in filepath.lower():
                analysis_result['file_access'].append('Located in temp directory')
                analysis_result['risk_score'] += 15
            
            if any(pattern in filename for pattern in ['update', 'install', 'setup']):
                analysis_result['suspicious_behavior'].append('Masquerading as installer')
                analysis_result['risk_score'] += 25
            
            # Determine if suspicious
            analysis_result['suspicious'] = analysis_result['risk_score'] > 30
            
            return analysis_result
            
        except Exception as e:
            logger.error(f"Error analyzing behavior: {e}")
            return {
                'suspicious': False,
                'suspicious_behavior': ['Analysis error'],
                'risk_score': 0,
                'description': f'Behavior analysis failed: {str(e)}'
            }

    def get_behavior_events(self, hours: int = 24, threat_level: str = None) -> List[Dict]:
        """Get behavior events from database"""
        try:
            cursor = self.db_conn.cursor()
            
            query = '''
                SELECT * FROM behavior_events 
                WHERE timestamp >= datetime('now', ?)
            '''
            params = [f'-{hours} hours']
            
            if threat_level:
                query += ' AND threat_level = ?'
                params.append(threat_level)
            
            query += ' ORDER BY timestamp DESC LIMIT 100'
            
            cursor.execute(query, params)
            columns = [col[0] for col in cursor.description]
            return [dict(zip(columns, row)) for row in cursor.fetchall()]
            
        except Exception as e:
            logger.error(f"Error getting behavior events: {e}")
            return []

    def get_statistics(self) -> Dict:
        """Get behavior monitoring statistics"""
        return {
            **self.stats,
            'monitoring_active': self.monitoring_active,
            'baselines_established': len(self.behavior_baselines),
            'whitelisted_processes': len(self.process_whitelist),
            'suspicious_patterns_loaded': sum(len(patterns) for patterns in self.suspicious_patterns.values())
        }

    def export_behavior_report(self, format: str = 'json') -> str:
        """Export behavior analysis report"""
        try:
            report = {
                'timestamp': datetime.now().isoformat(),
                'statistics': self.get_statistics(),
                'recent_events': self.get_behavior_events(24),
                'behavior_baselines': len(self.behavior_baselines),
                'suspicious_patterns': self.suspicious_patterns
            }
            
            if format.lower() == 'json':
                return json.dumps(report, indent=2)
            elif format.lower() == 'csv':
                return self._export_report_csv(report)
            else:
                return json.dumps(report, indent=2)
                
        except Exception as e:
            logger.error(f"Error exporting behavior report: {e}")
            return ""

    def _export_report_csv(self, report: Dict) -> str:
        """Export report as CSV"""
        csv_lines = []
        
        # Statistics
        csv_lines.append("Category,Value")
        for key, value in report.get('statistics', {}).items():
            csv_lines.append(f"{key},{value}")
        
        # Recent events
        csv_lines.append("\nRecent Events")
        csv_lines.append("Timestamp,Event Type,Threat Level,Description")
        for event in report.get('recent_events', []):
            csv_lines.append(
                f"{event.get('timestamp', '')},"
                f"{event.get('event_type', '')},"
                f"{event.get('threat_level', '')},"
                f"\"{event.get('description', '')}\""
            )
        
        return "\n".join(csv_lines)

    def cleanup(self):
        """Cleanup resources"""
        try:
            self.stop_monitoring()
            if hasattr(self, 'db_conn'):
                self.db_conn.close()
            logger.info("Behavior Monitor cleanup completed")
        except Exception as e:
            logger.error(f"Error during Behavior Monitor cleanup: {e}")

# Singleton instance
behavior_monitor_instance = AdvancedBehaviorMonitor()

def get_behavior_monitor() -> AdvancedBehaviorMonitor:
    """Get the behavior monitor instance"""
    return behavior_monitor_instance