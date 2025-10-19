#!/usr/bin/env python3
"""
USB Antivirus - Complete Professional Antivirus Solution
Enhanced with Real-time Scanning, Quarantine, Threat Popups, and Advanced Security Features
"""

import os
import json
import time
import hashlib
import shutil
import threading
import random
import platform
import psutil
from datetime import datetime, timedelta
from flask import Flask, request, jsonify, send_from_directory
from flask_cors import CORS
import sqlite3
from pathlib import Path
import logging
from typing import Dict, List, Optional, Tuple
import zipfile
import tempfile

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('data/antivirus.log'),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)

app = Flask(__name__, static_folder='frontend', static_url_path='')
CORS(app)

# Import backend modules
from backend.scanner import AdvancedFileScanner
from backend.usb_detector import USBDetector
from backend.arduino_controller import ArduinoController
from backend.heuristic_analyzer import HeuristicAnalyzer
from backend.behavior_monitor import BehaviorMonitor

# Initialize components
scanner = AdvancedFileScanner()
usb_detector = USBDetector()
arduino = ArduinoController()
heuristic_analyzer = HeuristicAnalyzer()
behavior_monitor = BehaviorMonitor()

# Global application state
class AppState:
    def __init__(self):
        self.current_threat_level = 0
        self.scan_results = {}
        self.recent_activity = []
        self.quarantined_files = []
        self.active_threats = []
        self.system_performance = {}
        self.security_events = []
        self.scan_history = []
        self.real_time_protection = True
        self.auto_quarantine = True
        self.last_system_scan = None
        self.connected_devices = []
        
        # Initialize database
        self.init_database()

    def init_database(self):
        """Initialize SQLite database for persistent storage"""
        os.makedirs('data', exist_ok=True)
        self.conn = sqlite3.connect('data/antivirus.db', check_same_thread=False)
        cursor = self.conn.cursor()
        
        # Create tables
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS scan_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_type TEXT NOT NULL,
                files_scanned INTEGER DEFAULT 0,
                threats_found INTEGER DEFAULT 0,
                scan_duration REAL DEFAULT 0,
                timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                results_json TEXT
            )
        ''')
        
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS quarantine (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                original_path TEXT NOT NULL,
                quarantined_path TEXT NOT NULL,
                threat_name TEXT NOT NULL,
                threat_type TEXT NOT NULL,
                file_hash TEXT,
                file_size INTEGER,
                quarantined_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                restored_at DATETIME,
                action_taken TEXT
            )
        ''')
        
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS security_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_type TEXT NOT NULL,
                severity TEXT NOT NULL,
                description TEXT NOT NULL,
                file_path TEXT,
                threat_name TEXT,
                timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                resolved BOOLEAN DEFAULT FALSE
            )
        ''')
        
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS system_stats (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                cpu_usage REAL,
                memory_usage REAL,
                disk_usage REAL,
                network_activity REAL,
                threat_level INTEGER,
                timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
            )
        ''')
        
        self.conn.commit()
        logger.info("Database initialized successfully")

    def add_scan_to_history(self, scan_type: str, files_scanned: int, 
                          threats_found: int, duration: float, results: dict):
        """Add scan record to history"""
        cursor = self.conn.cursor()
        cursor.execute('''
            INSERT INTO scan_history 
            (scan_type, files_scanned, threats_found, scan_duration, results_json)
            VALUES (?, ?, ?, ?, ?)
        ''', (scan_type, files_scanned, threats_found, duration, json.dumps(results)))
        self.conn.commit()
        
        # Keep in memory for quick access
        self.scan_history.append({
            'type': scan_type,
            'files_scanned': files_scanned,
            'threats_found': threats_found,
            'duration': duration,
            'timestamp': datetime.now().isoformat(),
            'results': results
        })
        
        # Keep only last 100 scans in memory
        if len(self.scan_history) > 100:
            self.scan_history.pop(0)

    def add_security_event(self, event_type: str, severity: str, 
                          description: str, file_path: str = None, 
                          threat_name: str = None):
        """Add security event to database"""
        cursor = self.conn.cursor()
        cursor.execute('''
            INSERT INTO security_events 
            (event_type, severity, description, file_path, threat_name)
            VALUES (?, ?, ?, ?, ?)
        ''', (event_type, severity, description, file_path, threat_name))
        self.conn.commit()
        
        event = {
            'type': event_type,
            'severity': severity,
            'description': description,
            'file_path': file_path,
            'threat_name': threat_name,
            'timestamp': datetime.now().isoformat(),
            'resolved': False
        }
        
        self.security_events.append(event)
        
        # Keep only last 200 events in memory
        if len(self.security_events) > 200:
            self.security_events.pop(0)
        
        logger.info(f"Security Event [{severity}]: {description}")

    def update_system_stats(self):
        """Update system performance statistics"""
        try:
            cpu_usage = psutil.cpu_percent(interval=1)
            memory_usage = psutil.virtual_memory().percent
            disk_usage = psutil.disk_usage('/').percent
            
            # Network activity (simplified)
            network_io = psutil.net_io_counters()
            network_activity = (network_io.bytes_sent + network_io.bytes_recv) / 1024 / 1024  # MB
            
            cursor = self.conn.cursor()
            cursor.execute('''
                INSERT INTO system_stats 
                (cpu_usage, memory_usage, disk_usage, network_activity, threat_level)
                VALUES (?, ?, ?, ?, ?)
            ''', (cpu_usage, memory_usage, disk_usage, network_activity, self.current_threat_level))
            self.conn.commit()
            
            self.system_performance = {
                'cpu_usage': cpu_usage,
                'memory_usage': memory_usage,
                'disk_usage': disk_usage,
                'network_activity': network_activity,
                'threat_level': self.current_threat_level,
                'timestamp': datetime.now().isoformat()
            }
            
        except Exception as e:
            logger.error(f"Error updating system stats: {e}")

    def get_recent_stats(self, hours: int = 24) -> List[Dict]:
        """Get recent system statistics"""
        cursor = self.conn.cursor()
        cursor.execute('''
            SELECT cpu_usage, memory_usage, disk_usage, network_activity, threat_level, timestamp
            FROM system_stats 
            WHERE timestamp >= datetime('now', ?)
            ORDER BY timestamp DESC
            LIMIT 100
        ''', (f'-{hours} hours',))
        
        rows = cursor.fetchall()
        return [
            {
                'cpu_usage': row[0],
                'memory_usage': row[1],
                'disk_usage': row[2],
                'network_activity': row[3],
                'threat_level': row[4],
                'timestamp': row[5]
            }
            for row in rows
        ]

app_state = AppState()

class ThreatPopupManager:
    def __init__(self):
        self.active_popups = []
        self.popup_history = []
        self.max_active_popups = 5

    def add_threat(self, threat_data: Dict) -> Dict:
        """Add a new threat popup"""
        if len(self.active_popups) >= self.max_active_popups:
            # Auto-quarantine if too many active popups
            if app_state.auto_quarantine:
                self.auto_handle_threat(threat_data)
                return threat_data
        
        popup_id = f"popup_{len(self.popup_history)}_{int(time.time())}"
        popup = {
            'id': popup_id,
            'file': threat_data['file'],
            'threat': threat_data['threat'],
            'type': threat_data['type'],
            'severity': threat_data.get('severity', 'MEDIUM'),
            'description': threat_data.get('description', 'Potential security threat detected'),
            'timestamp': datetime.now().isoformat(),
            'action_taken': None,
            'auto_handled': False
        }
        
        self.active_popups.append(popup)
        self.popup_history.append(popup)
        
        # Log security event
        app_state.add_security_event(
            'THREAT_DETECTED',
            popup['severity'],
            f"Threat detected: {popup['threat']}",
            popup['file'],
            popup['threat']
        )
        
        return popup

    def auto_handle_threat(self, threat_data: Dict):
        """Automatically handle threat based on severity"""
        action = 'quarantine' if app_state.auto_quarantine else 'ignore'
        
        if threat_data.get('severity') == 'CRITICAL' and app_state.auto_quarantine:
            success = scanner.quarantine_file(threat_data['file'])
            if success:
                action = 'quarantine'
                app_state.add_security_event(
                    'AUTO_QUARANTINE',
                    'INFO',
                    f"Automatically quarantined: {threat_data['file']}",
                    threat_data['file'],
                    threat_data['threat']
                )
        
        threat_data['action_taken'] = action
        threat_data['auto_handled'] = True
        threat_data['resolved_at'] = datetime.now().isoformat()

    def handle_action(self, popup_id: str, action: str) -> bool:
        """Handle user action for a threat"""
        for popup in self.active_popups:
            if popup['id'] == popup_id:
                popup['action_taken'] = action
                popup['resolved_at'] = datetime.now().isoformat()
                popup['resolved_by'] = 'user'
                
                # Execute the action
                if action == 'quarantine':
                    success = scanner.quarantine_file(popup['file'])
                    if success:
                        self._add_to_quarantine(popup)
                        app_state.add_security_event(
                            'MANUAL_QUARANTINE',
                            'INFO',
                            f"User quarantined: {popup['file']}",
                            popup['file'],
                            popup['threat']
                        )
                elif action == 'delete':
                    try:
                        os.remove(popup['file'])
                        app_state.add_security_event(
                            'FILE_DELETED',
                            'WARNING',
                            f"User deleted: {popup['file']}",
                            popup['file'],
                            popup['threat']
                        )
                    except Exception as e:
                        logger.error(f"Error deleting file: {e}")
                elif action == 'ignore':
                    app_state.add_security_event(
                        'THREAT_IGNORED',
                        'LOW',
                        f"User ignored threat: {popup['threat']}",
                        popup['file'],
                        popup['threat']
                    )
                
                # Remove from active popups
                self.active_popups = [p for p in self.active_popups if p['id'] != popup_id]
                return True
        
        return False

    def _add_to_quarantine(self, popup: Dict):
        """Add file to quarantine database"""
        try:
            file_size = os.path.getsize(popup['file']) if os.path.exists(popup['file']) else 0
            file_hash = scanner.calculate_file_hash(popup['file'])
            
            cursor = app_state.conn.cursor()
            cursor.execute('''
                INSERT INTO quarantine 
                (original_path, quarantined_path, threat_name, threat_type, file_hash, file_size)
                VALUES (?, ?, ?, ?, ?, ?)
            ''', (
                popup['file'], 
                f"data/quarantine/quarantined_{int(time.time())}_{os.path.basename(popup['file'])}",
                popup['threat'],
                popup['type'],
                file_hash,
                file_size
            ))
            app_state.conn.commit()
            
        except Exception as e:
            logger.error(f"Error adding to quarantine database: {e}")

    def get_active_popups(self) -> List[Dict]:
        """Get all active popups"""
        return [p for p in self.active_popups if p['action_taken'] is None]

    def get_popup_history(self, limit: int = 50) -> List[Dict]:
        """Get popup history"""
        return self.popup_history[-limit:]

threat_popup = ThreatPopupManager()

# Background monitoring thread
class BackgroundMonitor(threading.Thread):
    def __init__(self):
        super().__init__()
        self.daemon = True
        self.running = True
        self.monitor_interval = 30  # seconds

    def run(self):
        """Main monitoring loop"""
        logger.info("Background monitor started")
        
        while self.running:
            try:
                # Update system statistics
                app_state.update_system_stats()
                
                # Monitor USB devices
                self.monitor_usb_devices()
                
                # Check system health
                self.check_system_health()
                
                # Monitor network activity
                self.monitor_network_activity()
                
                # Clean up old data
                self.cleanup_old_data()
                
            except Exception as e:
                logger.error(f"Background monitor error: {e}")
            
            time.sleep(self.monitor_interval)

    def monitor_usb_devices(self):
        """Monitor USB device changes"""
        current_usb = usb_detector.get_usb_devices()
        
        # Check for new devices
        for device in current_usb:
            if device not in app_state.connected_devices:
                app_state.add_security_event(
                    'USB_CONNECTED',
                    'INFO',
                    f"USB device connected: {device['name']}",
                    None,
                    None
                )
                logger.info(f"New USB device connected: {device['name']}")
        
        # Check for removed devices
        for device in app_state.connected_devices:
            if device not in current_usb:
                app_state.add_security_event(
                    'USB_DISCONNECTED',
                    'INFO',
                    f"USB device disconnected: {device['name']}",
                    None,
                    None
                )
                logger.info(f"USB device disconnected: {device['name']}")
        
        app_state.connected_devices = current_usb

    def check_system_health(self):
        """Check system health and performance"""
        try:
            # Check CPU usage
            cpu_usage = psutil.cpu_percent(interval=1)
            if cpu_usage > 90:
                app_state.add_security_event(
                    'HIGH_CPU_USAGE',
                    'MEDIUM',
                    f"High CPU usage detected: {cpu_usage}%",
                    None,
                    None
                )
            
            # Check memory usage
            memory_usage = psutil.virtual_memory().percent
            if memory_usage > 85:
                app_state.add_security_event(
                    'HIGH_MEMORY_USAGE',
                    'MEDIUM',
                    f"High memory usage detected: {memory_usage}%",
                    None,
                    None
                )
            
            # Check disk space
            disk_usage = psutil.disk_usage('/').percent
            if disk_usage > 90:
                app_state.add_security_event(
                    'LOW_DISK_SPACE',
                    'LOW',
                    f"Low disk space: {disk_usage}% used",
                    None,
                    None
                )
                
        except Exception as e:
            logger.error(f"System health check error: {e}")

    def monitor_network_activity(self):
        """Monitor network activity for anomalies"""
        try:
            # Simple network monitoring
            net_io = psutil.net_io_counters()
            current_activity = net_io.bytes_sent + net_io.bytes_recv
            
            # Check for unusual network activity (simplified)
            if hasattr(self, 'last_network_activity'):
                activity_change = abs(current_activity - self.last_network_activity)
                if activity_change > 100 * 1024 * 1024:  # 100 MB change
                    app_state.add_security_event(
                        'HIGH_NETWORK_ACTIVITY',
                        'MEDIUM',
                        "Unusual network activity detected",
                        None,
                        None
                    )
            
            self.last_network_activity = current_activity
            
        except Exception as e:
            logger.error(f"Network monitoring error: {e}")

    def cleanup_old_data(self):
        """Clean up old system data"""
        try:
            cursor = app_state.conn.cursor()
            
            # Delete system stats older than 7 days
            cursor.execute("DELETE FROM system_stats WHERE timestamp < datetime('now', '-7 days')")
            
            # Delete resolved security events older than 30 days
            cursor.execute("DELETE FROM security_events WHERE resolved = 1 AND timestamp < datetime('now', '-30 days')")
            
            app_state.conn.commit()
            
        except Exception as e:
            logger.error(f"Cleanup error: {e}")

# Start background monitor
background_monitor = BackgroundMonitor()
background_monitor.start()

# Flask Routes
@app.route('/')
def serve_frontend():
    """Serve the main HTML interface"""
    return send_from_directory('frontend', 'index.html')

@app.route('/api/status')
def get_status():
    """Get comprehensive system status"""
    return jsonify({
        'threat_level': app_state.current_threat_level,
        'usb_connected': usb_detector.is_usb_connected(),
        'arduino_connected': arduino.is_connected(),
        'recent_activity': app_state.recent_activity[-10:],
        'signature_count': scanner.get_signature_count(),
        'active_threats': len(threat_popup.get_active_popups()),
        'quarantined_count': len(get_quarantine_files()),
        'system_performance': app_state.system_performance,
        'real_time_protection': app_state.real_time_protection,
        'auto_quarantine': app_state.auto_quarantine,
        'connected_devices': app_state.connected_devices,
        'last_system_scan': app_state.last_system_scan
    })

@app.route('/api/scan/usb', methods=['POST'])
def scan_usb():
    """Scan USB devices with comprehensive analysis"""
    if not usb_detector.is_usb_connected():
        return jsonify({'error': 'No USB device connected'}), 400
    
    usb_path = usb_detector.get_usb_path()
    log_activity(f"Starting comprehensive USB scan on {usb_path}")
    
    thread = threading.Thread(target=perform_comprehensive_scan, args=('usb', usb_path))
    thread.daemon = True
    thread.start()
    
    return jsonify({
        'message': 'USB scan started', 
        'path': usb_path,
        'scan_id': f"usb_scan_{int(time.time())}"
    })

@app.route('/api/scan/full', methods=['POST'])
def full_scan():
    """Perform full system scan"""
    log_activity("Starting full system scan")
    
    thread = threading.Thread(target=perform_comprehensive_scan, args=('full', None))
    thread.daemon = True
    thread.start()
    
    return jsonify({
        'message': 'Full system scan started',
        'scan_id': f"full_scan_{int(time.time())}"
    })

@app.route('/api/scan/quick', methods=['POST'])
def quick_scan():
    """Perform quick system scan"""
    log_activity("Starting quick scan")
    
    thread = threading.Thread(target=perform_comprehensive_scan, args=('quick', None))
    thread.daemon = True
    thread.start()
    
    return jsonify({
        'message': 'Quick scan started',
        'scan_id': f"quick_scan_{int(time.time())}"
    })

@app.route('/api/scan/custom', methods=['POST'])
def custom_scan():
    """Perform custom scan on specific path"""
    data = request.json
    path = data.get('path', '')
    
    if not path or not os.path.exists(path):
        return jsonify({'error': 'Invalid path'}), 400
    
    log_activity(f"Starting custom scan on {path}")
    
    thread = threading.Thread(target=perform_comprehensive_scan, args=('custom', path))
    thread.daemon = True
    thread.start()
    
    return jsonify({
        'message': f'Custom scan started on {path}',
        'scan_id': f"custom_scan_{int(time.time())}"
    })

@app.route('/api/scan/arduino', methods=['POST'])
def arduino_scan():
    """Perform hardware-assisted scan"""
    if not arduino.is_connected():
        return jsonify({'error': 'Arduino not connected'}), 400
    
    log_activity("Starting Arduino-assisted scan")
    arduino.scan_started()
    
    thread = threading.Thread(target=perform_arduino_scan)
    thread.daemon = True
    thread.start()
    
    return jsonify({
        'message': 'Arduino scan started',
        'scan_id': f"arduino_scan_{int(time.time())}"
    })

@app.route('/api/scan/scheduled', methods=['POST'])
def scheduled_scan():
    """Schedule a scan for later execution"""
    data = request.json
    scan_type = data.get('scan_type', 'quick')
    schedule_time = data.get('schedule_time')  # ISO format
    
    # Implementation for scheduled scans
    # This would typically use a task queue like Celery
    # For now, we'll simulate scheduling
    
    log_activity(f"Scheduled {scan_type} scan for {schedule_time}")
    
    return jsonify({
        'message': f'{scan_type} scan scheduled',
        'scheduled_time': schedule_time
    })

@app.route('/api/threats/popups')
def get_threat_popups():
    """Get active threat popups"""
    return jsonify({
        'active_popups': threat_popup.get_active_popups(),
        'total_popups_today': len([p for p in threat_popup.popup_history 
                                 if datetime.fromisoformat(p['timestamp']).date() == datetime.now().date()])
    })

@app.route('/api/threats/action', methods=['POST'])
def handle_threat_action():
    """Handle user action for a threat"""
    data = request.json
    popup_id = data.get('popup_id')
    action = data.get('action')
    
    if not popup_id or not action:
        return jsonify({'error': 'Missing popup_id or action'}), 400
    
    success = threat_popup.handle_action(popup_id, action)
    
    if success:
        return jsonify({'message': f'Action {action} completed'})
    else:
        return jsonify({'error': 'Popup not found'}), 404

@app.route('/api/quarantine')
def get_quarantine():
    """Get quarantined files with pagination"""
    page = request.args.get('page', 1, type=int)
    per_page = request.args.get('per_page', 20, type=int)
    
    files = get_quarantine_files()
    start_idx = (page - 1) * per_page
    end_idx = start_idx + per_page
    
    return jsonify({
        'files': files[start_idx:end_idx],
        'total': len(files),
        'page': page,
        'per_page': per_page,
        'total_pages': (len(files) + per_page - 1) // per_page
    })

@app.route('/api/quarantine/restore', methods=['POST'])
def restore_quarantine():
    """Restore file from quarantine"""
    data = request.json
    file_id = data.get('file_id')
    
    success, message = restore_quarantine_file(file_id)
    
    if success:
        return jsonify({'message': message})
    else:
        return jsonify({'error': message}), 400

@app.route('/api/quarantine/delete', methods=['POST'])
def delete_quarantine():
    """Permanently delete quarantined file"""
    data = request.json
    file_id = data.get('file_id')
    
    success, message = delete_quarantine_file(file_id)
    
    if success:
        return jsonify({'message': message})
    else:
        return jsonify({'error': message}), 400

@app.route('/api/quarantine/clear', methods=['POST'])
def clear_quarantine():
    """Clear all quarantined files"""
    try:
        cursor = app_state.conn.cursor()
        cursor.execute("DELETE FROM quarantine")
        app_state.conn.commit()
        
        log_activity("Quarantine cleared")
        return jsonify({'message': 'Quarantine cleared successfully'})
    except Exception as e:
        return jsonify({'error': f'Failed to clear quarantine: {str(e)}'}), 400

@app.route('/api/settings', methods=['GET'])
def get_settings():
    """Get application settings"""
    return jsonify({
        'real_time_protection': app_state.real_time_protection,
        'auto_quarantine': app_state.auto_quarantine,
        'scan_sensitivity': scanner.scan_sensitivity,
        'heuristic_analysis': heuristic_analyzer.enabled,
        'behavior_monitoring': behavior_monitor.enabled,
        'update_frequency': 'daily',
        'log_retention_days': 30
    })

@app.route('/api/settings', methods=['POST'])
def update_settings():
    """Update application settings"""
    data = request.json
    
    if 'real_time_protection' in data:
        app_state.real_time_protection = data['real_time_protection']
        log_activity(f"Real-time protection {'enabled' if app_state.real_time_protection else 'disabled'}")
    
    if 'auto_quarantine' in data:
        app_state.auto_quarantine = data['auto_quarantine']
        log_activity(f"Auto-quarantine {'enabled' if app_state.auto_quarantine else 'disabled'}")
    
    if 'scan_sensitivity' in data:
        scanner.scan_sensitivity = data['scan_sensitivity']
        log_activity(f"Scan sensitivity set to {scanner.scan_sensitivity}")
    
    return jsonify({'message': 'Settings updated successfully'})

@app.route('/api/dashboard/stats')
def get_dashboard_stats():
    """Get dashboard statistics"""
    # Recent scans
    cursor = app_state.conn.cursor()
    cursor.execute('''
        SELECT scan_type, COUNT(*), AVG(threats_found), AVG(scan_duration)
        FROM scan_history 
        WHERE timestamp >= datetime('now', '-7 days')
        GROUP BY scan_type
    ''')
    scan_stats = cursor.fetchall()
    
    # Threat distribution
    cursor.execute('''
        SELECT threat_type, COUNT(*) 
        FROM quarantine 
        WHERE quarantined_at >= datetime('now', '-30 days')
        GROUP BY threat_type
    ''')
    threat_dist = cursor.fetchall()
    
    # System performance trends
    performance_data = app_state.get_recent_stats(24)
    
    return jsonify({
        'scan_statistics': [
            {'type': row[0], 'count': row[1], 'avg_threats': row[2], 'avg_duration': row[3]}
            for row in scan_stats
        ],
        'threat_distribution': [
            {'type': row[0], 'count': row[1]}
            for row in threat_dist
        ],
        'performance_trends': performance_data,
        'total_scans_today': len([s for s in app_state.scan_history 
                                if datetime.fromisoformat(s['timestamp']).date() == datetime.now().date()]),
        'threats_blocked_today': len([p for p in threat_popup.popup_history 
                                    if datetime.fromisoformat(p['timestamp']).date() == datetime.now().date()])
    })

@app.route('/api/logs')
def get_logs():
    """Get application logs"""
    try:
        with open('data/antivirus.log', 'r') as f:
            logs = f.readlines()[-100:]  # Last 100 lines
        return jsonify({'logs': logs})
    except FileNotFoundError:
        return jsonify({'logs': []})

@app.route('/api/scan/history')
def get_scan_history():
    """Get scan history"""
    page = request.args.get('page', 1, type=int)
    per_page = request.args.get('per_page', 10, type=int)
    
    start_idx = (page - 1) * per_page
    end_idx = start_idx + per_page
    
    return jsonify({
        'scans': app_state.scan_history[start_idx:end_idx],
        'total': len(app_state.scan_history),
        'page': page,
        'per_page': per_page
    })

@app.route('/api/security/events')
def get_security_events():
    """Get security events"""
    page = request.args.get('page', 1, type=int)
    per_page = request.args.get('per_page', 20, type=int)
    
    start_idx = (page - 1) * per_page
    end_idx = start_idx + per_page
    
    return jsonify({
        'events': app_state.security_events[start_idx:end_idx],
        'total': len(app_state.security_events),
        'page': page,
        'per_page': per_page
    })

@app.route('/api/threat-level')
def get_threat_level():
    """Get current threat level with detailed system status"""
    status_data = calculate_system_security_status(app_state.current_threat_level)
    return jsonify(status_data)

@app.route('/api/arduino/connect', methods=['POST'])
def connect_arduino():
    """Connect to Arduino"""
    success = arduino.connect()
    if success:
        log_activity("Arduino connected successfully")
        return jsonify({'message': 'Arduino connected'})
    else:
        return jsonify({'error': 'Failed to connect Arduino'}), 400

@app.route('/api/arduino/disconnect', methods=['POST'])
def disconnect_arduino():
    """Disconnect Arduino"""
    arduino.disconnect()
    log_activity("Arduino disconnected")
    return jsonify({'message': 'Arduino disconnected'})

@app.route('/api/arduino/test', methods=['POST'])
def test_arduino():
    """Test Arduino connection and controls"""
    if arduino.test_connection():
        return jsonify({'message': 'Arduino test successful'})
    else:
        return jsonify({'error': 'Arduino test failed'}), 400

@app.route('/api/system/optimize', methods=['POST'])
def optimize_system():
    """Perform system optimization"""
    try:
        # Clear temporary files
        temp_dirs = [
            '/tmp',
            os.path.expanduser('~/AppData/Local/Temp'),
            os.path.expanduser('~/tmp')
        ]
        
        cleaned_files = 0
        for temp_dir in temp_dirs:
            if os.path.exists(temp_dir):
                for file in os.listdir(temp_dir):
                    try:
                        file_path = os.path.join(temp_dir, file)
                        if os.path.isfile(file_path):
                            os.remove(file_path)
                            cleaned_files += 1
                    except:
                        pass
        
        log_activity(f"System optimization completed: {cleaned_files} temp files removed")
        return jsonify({'message': f'Optimization completed: {cleaned_files} files cleaned'})
        
    except Exception as e:
        return jsonify({'error': f'Optimization failed: {str(e)}'}), 400

@app.route('/api/update/signatures', methods=['POST'])
def update_signatures():
    """Update virus signatures"""
    try:
        success = scanner.update_signatures()
        if success:
            log_activity("Virus signatures updated successfully")
            return jsonify({'message': 'Signatures updated successfully'})
        else:
            return jsonify({'error': 'Failed to update signatures'}), 400
    except Exception as e:
        return jsonify({'error': f'Update failed: {str(e)}'}), 400

# Utility Functions
def perform_comprehensive_scan(scan_type: str, path: str):
    """Perform comprehensive scanning with multiple analysis techniques"""
    global app_state
    
    start_time = time.time()
    
    try:
        # Initialize scan results
        scan_results = {
            'scan_type': scan_type,
            'start_time': datetime.now().isoformat(),
            'files_scanned': 0,
            'infected_files': 0,
            'suspicious_files': 0,
            'cleaned_files': 0,
            'threats_found': [],
            'scan_duration': 0,
            'heuristic_findings': [],
            'behavior_analysis': []
        }
        
        # Get files to scan based on type
        if scan_type == 'usb':
            files_to_scan = scanner.get_files_from_path(path, max_files=200)
            scan_target = f"USB Drive ({path})"
        elif scan_type == 'full':
            files_to_scan = scanner.get_system_files()
            scan_target = "Full System"
        elif scan_type == 'quick':
            files_to_scan = scanner.get_quick_scan_files()
            scan_target = "Quick Scan Areas"
        else:  # custom
            files_to_scan = scanner.get_files_from_path(path, max_files=100)
            scan_target = f"Custom Path ({path})"
        
        total_files = len(files_to_scan)
        threats_detected = []
        
        # Scan files with progress simulation
        for i, filepath in enumerate(files_to_scan):
            # Simulate scanning progress
            progress = int((i + 1) / total_files * 100)
            
            # Perform multiple analysis techniques
            threat_detected = False
            
            # 1. Signature-based scanning
            signature_result = scanner.scan_file_signatures(filepath)
            if signature_result:
                threats_detected.append(signature_result)
                threat_detected = True
            
            # 2. Heuristic analysis
            heuristic_result = heuristic_analyzer.analyze_file(filepath)
            if heuristic_result and heuristic_result['risk_level'] in ['HIGH', 'CRITICAL']:
                threats_detected.append({
                    'file': filepath,
                    'threat': f"Heuristic: {heuristic_result['anomaly_type']}",
                    'type': 'SUSPICIOUS',
                    'severity': heuristic_result['risk_level'],
                    'description': heuristic_result['description']
                })
                threat_detected = True
            
            # 3. Behavioral analysis
            behavior_result = behavior_monitor.analyze_behavior(filepath)
            if behavior_result and behavior_result['suspicious']:
                threats_detected.append({
                    'file': filepath,
                    'threat': f"Behavior: {behavior_result['suspicious_behavior']}",
                    'type': 'BEHAVIORAL',
                    'severity': 'MEDIUM',
                    'description': behavior_result['description']
                })
                threat_detected = True
            
            # Create popup for detected threats
            if threat_detected:
                for threat in threats_detected[-3:]:  # Last 3 threats
                    popup = threat_popup.add_threat(threat)
                    
                    # Auto-quarantine based on settings
                    if app_state.auto_quarantine and threat['severity'] in ['HIGH', 'CRITICAL']:
                        scanner.quarantine_file(threat['file'])
                        threat['auto_quarantined'] = True
            
            # Update threat level in real-time
            app_state.current_threat_level = min(
                app_state.current_threat_level + (10 if threat_detected else 0), 
                100
            )
            
            # Alert Arduino if connected
            if arduino.is_connected() and threat_detected:
                arduino.update_threat_level(app_state.current_threat_level)
        
        # Finalize scan results
        scan_duration = time.time() - start_time
        scan_results.update({
            'files_scanned': total_files,
            'infected_files': len([t for t in threats_detected if t['severity'] in ['HIGH', 'CRITICAL']]),
            'suspicious_files': len([t for t in threats_detected if t['severity'] in ['LOW', 'MEDIUM']]),
            'threats_found': threats_detected,
            'scan_duration': scan_duration,
            'end_time': datetime.now().isoformat()
        })
        
        # Update application state
        app_state.scan_results = scan_results
        app_state.last_system_scan = datetime.now().isoformat()
        
        # Add to history
        app_state.add_scan_to_history(
            scan_type, total_files, len(threats_detected), 
            scan_duration, scan_results
        )
        
        log_activity(f"{scan_type.capitalize()} scan completed: {len(threats_detected)} threats found in {scan_duration:.2f}s")
        
    except Exception as e:
        logger.error(f"Comprehensive scan error: {e}")
        log_activity(f"Scan error: {str(e)}")

def perform_arduino_scan():
    """Perform hardware-assisted scan with Arduino feedback"""
    global app_state
    
    try:
        arduino.scan_progress(10)
        time.sleep(1)
        
        # Simulate comprehensive hardware-assisted scan
        arduino.scan_progress(30)
        
        # Perform actual scanning
        results = scanner.quick_scan()
        threats_found = len(results.get('threats_found', []))
        
        arduino.scan_progress(70)
        
        # Update threat level based on findings
        if threats_found > 0:
            app_state.current_threat_level = min(app_state.current_threat_level + threats_found * 20, 100)
            arduino.update_threat_level(app_state.current_threat_level)
        
        arduino.scan_progress(100)
        arduino.scan_completed(app_state.current_threat_level)
        
        app_state.scan_results = results
        app_state.last_system_scan = datetime.now().isoformat()
        
        log_activity(f"Arduino scan completed: {threats_found} threats found")
        
    except Exception as e:
        arduino.scan_error()
        logger.error(f"Arduino scan error: {e}")
        log_activity(f"Arduino scan error: {str(e)}")

def calculate_system_security_status(threat_score: int) -> Dict:
    """Calculate comprehensive system security status"""
    
    # Get additional system metrics
    system_health = get_system_health_metrics()
    recent_threats = len([p for p in threat_popup.popup_history 
                         if datetime.fromisoformat(p['timestamp']) > datetime.now() - timedelta(hours=24)])
    
    # Calculate overall security score (0-100)
    base_score = 100 - threat_score
    health_penalty = (100 - system_health['health_score']) * 0.3
    threat_penalty = min(recent_threats * 5, 30)
    
    security_score = max(0, base_score - health_penalty - threat_penalty)
    
    # Determine security level
    if security_score >= 90:
        status = {
            'level': 'OPTIMAL',
            'color': '#00ff00',
            'message': 'System security is optimal',
            'percentage': security_score,
            'icon': '🛡️',
            'recommendation': 'Continue regular monitoring and scans',
            'risk_level': 'Very Low',
            'health_metrics': system_health,
            'recent_threats': recent_threats,
            'protection_status': 'Fully Protected'
        }
    elif security_score >= 75:
        status = {
            'level': 'SECURE',
            'color': '#90ee90',
            'message': 'System is secure with minor issues',
            'percentage': security_score,
            'icon': '✅',
            'recommendation': 'Run quick scan to address minor issues',
            'risk_level': 'Low',
            'health_metrics': system_health,
            'recent_threats': recent_threats,
            'protection_status': 'Well Protected'
        }
    elif security_score >= 60:
        status = {
            'level': 'MODERATE',
            'color': '#ffa500',
            'message': 'Moderate security risk detected',
            'percentage': security_score,
            'icon': '⚠️',
            'recommendation': 'Perform full system scan and review threats',
            'risk_level': 'Medium',
            'health_metrics': system_health,
            'recent_threats': recent_threats,
            'protection_status': 'Partially Protected'
        }
    elif security_score >= 40:
        status = {
            'level': 'AT_RISK',
            'color': '#ff6b35',
            'message': 'System is at risk - immediate action recommended',
            'percentage': security_score,
            'icon': '🚨',
            'recommendation': 'Run comprehensive scan and quarantine threats',
            'risk_level': 'High',
            'health_metrics': system_health,
            'recent_threats': recent_threats,
            'protection_status': 'At Risk'
        }
    else:
        status = {
            'level': 'CRITICAL',
            'color': '#ff0000',
            'message': 'CRITICAL SECURITY RISK - IMMEDIATE ACTION REQUIRED',
            'percentage': security_score,
            'icon': '🔥',
            'recommendation': 'Emergency scan required. Isolate system if necessary.',
            'risk_level': 'Critical',
            'health_metrics': system_health,
            'recent_threats': recent_threats,
            'protection_status': 'Critical Risk'
        }
    
    return status

def get_system_health_metrics() -> Dict:
    """Get comprehensive system health metrics"""
    try:
        # CPU usage
        cpu_usage = psutil.cpu_percent(interval=1)
        
        # Memory usage
        memory = psutil.virtual_memory()
        memory_usage = memory.percent
        
        # Disk usage
        disk = psutil.disk_usage('/')
        disk_usage = disk.percent
        
        # System uptime
        uptime = time.time() - psutil.boot_time()
        
        # Recent security events
        recent_events = len([e for e in app_state.security_events 
                           if datetime.fromisoformat(e['timestamp']) > datetime.now() - timedelta(hours=24)])
        
        # Calculate overall health score (0-100)
        health_score = 100
        health_score -= cpu_usage * 0.3
        health_score -= memory_usage * 0.3
        health_score -= disk_usage * 0.2
        health_score -= min(recent_events * 2, 20)
        
        health_score = max(0, min(100, health_score))
        
        return {
            'cpu_usage': cpu_usage,
            'memory_usage': memory_usage,
            'disk_usage': disk_usage,
            'uptime_hours': uptime / 3600,
            'recent_security_events': recent_events,
            'health_score': health_score,
            'timestamp': datetime.now().isoformat()
        }
        
    except Exception as e:
        logger.error(f"Error getting system health: {e}")
        return {
            'cpu_usage': 0,
            'memory_usage': 0,
            'disk_usage': 0,
            'uptime_hours': 0,
            'recent_security_events': 0,
            'health_score': 0,
            'timestamp': datetime.now().isoformat()
        }

def get_quarantine_files() -> List[Dict]:
    """Get all quarantined files from database"""
    try:
        cursor = app_state.conn.cursor()
        cursor.execute('''
            SELECT id, original_path, quarantined_path, threat_name, threat_type, 
                   file_hash, file_size, quarantined_at, restored_at, action_taken
            FROM quarantine 
            WHERE restored_at IS NULL
            ORDER BY quarantined_at DESC
        ''')
        
        rows = cursor.fetchall()
        return [
            {
                'id': row[0],
                'original_path': row[1],
                'quarantined_path': row[2],
                'threat_name': row[3],
                'threat_type': row[4],
                'file_hash': row[5],
                'file_size': row[6],
                'quarantined_at': row[7],
                'restored_at': row[8],
                'action_taken': row[9]
            }
            for row in rows
        ]
    except Exception as e:
        logger.error(f"Error getting quarantine files: {e}")
        return []

def restore_quarantine_file(file_id: int) -> Tuple[bool, str]:
    """Restore file from quarantine"""
    try:
        cursor = app_state.conn.cursor()
        cursor.execute('''
            SELECT original_path, quarantined_path 
            FROM quarantine 
            WHERE id = ? AND restored_at IS NULL
        ''', (file_id,))
        
        row = cursor.fetchone()
        if not row:
            return False, "File not found in quarantine"
        
        original_path, quarantined_path = row
        
        if not os.path.exists(quarantined_path):
            return False, "Quarantined file not found"
        
        # Restore file
        shutil.move(quarantined_path, original_path)
        
        # Update database
        cursor.execute('''
            UPDATE quarantine 
            SET restored_at = CURRENT_TIMESTAMP, action_taken = 'restored'
            WHERE id = ?
        ''', (file_id,))
        app_state.conn.commit()
        
        log_activity(f"File restored from quarantine: {original_path}")
        return True, "File restored successfully"
        
    except Exception as e:
        return False, f"Restore failed: {str(e)}"

def delete_quarantine_file(file_id: int) -> Tuple[bool, str]:
    """Permanently delete quarantined file"""
    try:
        cursor = app_state.conn.cursor()
        cursor.execute('''
            SELECT quarantined_path 
            FROM quarantine 
            WHERE id = ? AND restored_at IS NULL
        ''', (file_id,))
        
        row = cursor.fetchone()
        if not row:
            return False, "File not found in quarantine"
        
        quarantined_path = row[0]
        
        if os.path.exists(quarantined_path):
            os.remove(quarantined_path)
        
        # Update database
        cursor.execute('''
            UPDATE quarantine 
            SET restored_at = CURRENT_TIMESTAMP, action_taken = 'deleted'
            WHERE id = ?
        ''', (file_id,))
        app_state.conn.commit()
        
        log_activity(f"File permanently deleted from quarantine: {quarantined_path}")
        return True, "File permanently deleted"
        
    except Exception as e:
        return False, f"Delete failed: {str(e)}"

def log_activity(message: str):
    """Log activity with timestamp"""
    timestamp = datetime.now().strftime("%H:%M:%S")
    activity = f"[{timestamp}] {message}"
    app_state.recent_activity.append(activity)
    
    # Keep only last 100 activities in memory
    if len(app_state.recent_activity) > 100:
        app_state.recent_activity.pop(0)
    
    logger.info(message)

# Initialize application
def initialize_application():
    """Initialize the antivirus application"""
    logger.info("Initializing USB Antivirus Application")
    
    # Create necessary directories
    os.makedirs('data/quarantine', exist_ok=True)
    os.makedirs('data/backups', exist_ok=True)
    os.makedirs('data/logs', exist_ok=True)
    
    # Load initial signatures
    scanner.load_signatures()
    
    # Start background services
    behavior_monitor.start_monitoring()
    
    log_activity("USB Antivirus Application started successfully")
    logger.info("Application initialization completed")

if __name__ == '__main__':
    print("🚀 Starting Professional USB Antivirus Server...")
    print("📡 Server running on http://localhost:5000")
    print("🔍 Open your browser and navigate to the above URL")
    print("🛡️  Advanced features enabled: Quarantine, Real-time Protection, Heuristic Analysis")
    
    # Initialize application
    initialize_application()
    
    # Start Flask application
    app.run(debug=False, host='0.0.0.0', port=5000, threaded=True)