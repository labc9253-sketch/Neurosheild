#!/usr/bin/env python3
"""
Enhanced Arduino Controller - Advanced Hardware Integration and Control
Features: Real-time communication, sensor monitoring, threat visualization, and automated responses
"""

import serial
import serial.tools.list_ports
import time
import threading
import json
import logging
import hashlib
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Tuple, Any
from enum import Enum
import queue
import struct
import binascii
import platform
import subprocess
import os

# Configure logging
logger = logging.getLogger(__name__)

class ArduinoCommand(Enum):
    SCAN_START = "SCAN_START"
    SCAN_PROGRESS = "SCAN_PROGRESS"
    SCAN_COMPLETE = "SCAN_COMPLETE"
    THREAT_LEVEL = "THREAT_LEVEL"
    THREAT_DETECTED = "THREAT_DETECTED"
    SYSTEM_STATUS = "SYSTEM_STATUS"
    LED_CONTROL = "LED_CONTROL"
    BUZZER_CONTROL = "BUZZER_CONTROL"
    SENSOR_READ = "SENSOR_READ"
    CALIBRATE = "CALIBRATE"
    TEST = "TEST"
    EMERGENCY = "EMERGENCY"

class LEDColor(Enum):
    GREEN = "GREEN"
    YELLOW = "YELLOW"
    ORANGE = "ORANGE"
    RED = "RED"
    BLUE = "BLUE"
    PURPLE = "PURPLE"
    WHITE = "WHITE"
    OFF = "OFF"

class BuzzerMode(Enum):
    OFF = "OFF"
    BEEP = "BEEP"
    ALERT = "ALERT"
    EMERGENCY = "EMERGENCY"
    SUCCESS = "SUCCESS"
    WARNING = "WARNING"

class AdvancedArduinoController:
    """
    Advanced Arduino controller with comprehensive hardware integration
    """
    
    def __init__(self):
        self.serial_conn = None
        self.connected = False
        self.port = None
        self.baudrate = 115200
        self.timeout = 2
        self.write_timeout = 2
        
        # Communication settings
        self.auto_reconnect = True
        self.max_reconnect_attempts = 5
        self.reconnect_delay = 3
        
        # Message queues
        self.command_queue = queue.Queue()
        self.response_queue = queue.Queue()
        self.sensor_data_queue = queue.Queue()
        
        # Thread management
        self.read_thread = None
        self.write_thread = None
        self.monitor_thread = None
        self.running = False
        
        # Device state
        self.device_state = {
            'firmware_version': 'Unknown',
            'hardware_model': 'Unknown',
            'led_color': LEDColor.OFF.value,
            'buzzer_mode': BuzzerMode.OFF.value,
            'last_communication': None,
            'signal_strength': 0,
            'sensor_data': {},
            'system_health': 'UNKNOWN'
        }
        
        # Command history
        self.command_history = []
        self.max_history_size = 1000
        
        # Statistics
        self.stats = {
            'commands_sent': 0,
            'responses_received': 0,
            'communication_errors': 0,
            'reconnect_attempts': 0,
            'total_uptime': 0,
            'threat_alerts_triggered': 0
        }
        
        # Sensor configurations
        self.sensor_config = {
            'temperature': {'enabled': True, 'interval': 5000},
            'humidity': {'enabled': True, 'interval': 5000},
            'motion': {'enabled': True, 'interval': 1000},
            'light': {'enabled': True, 'interval': 3000},
            'sound': {'enabled': False, 'interval': 500},
            'vibration': {'enabled': False, 'interval': 200}
        }
        
        # Threat response configurations
        self.threat_response_config = {
            'low': {'led': LEDColor.BLUE, 'buzzer': BuzzerMode.OFF},
            'medium': {'led': LEDColor.YELLOW, 'buzzer': BuzzerMode.BEEP},
            'high': {'led': LEDColor.ORANGE, 'buzzer': BuzzerMode.WARNING},
            'critical': {'led': LEDColor.RED, 'buzzer': BuzzerMode.ALERT}
        }
        
        # Initialize components
        self._initialize_communication_protocol()
        self._load_device_profiles()
        
        logger.info("Advanced Arduino Controller initialized")

    def _initialize_communication_protocol(self):
        """Initialize communication protocol and message formats"""
        self.protocol = {
            'start_byte': b'\xAA',
            'end_byte': b'\xBB',
            'escape_byte': b'\xCC',
            'max_packet_size': 256,
            'checksum_enabled': True
        }
        
        # Command structure
        self.command_formats = {
            'SCAN_START': {'code': 0x01, 'params': []},
            'SCAN_PROGRESS': {'code': 0x02, 'params': ['percentage']},
            'SCAN_COMPLETE': {'code': 0x03, 'params': ['threat_level']},
            'THREAT_LEVEL': {'code': 0x04, 'params': ['level']},
            'THREAT_DETECTED': {'code': 0x05, 'params': ['threat_type', 'confidence']},
            'LED_CONTROL': {'code': 0x06, 'params': ['color', 'brightness', 'pattern']},
            'BUZZER_CONTROL': {'code': 0x07, 'params': ['mode', 'frequency', 'duration']},
            'SENSOR_READ': {'code': 0x08, 'params': ['sensor_type']},
            'SYSTEM_STATUS': {'code': 0x09, 'params': []},
            'CALIBRATE': {'code': 0x0A, 'params': ['sensor_type']},
            'TEST': {'code': 0x0B, 'params': ['test_type']},
            'EMERGENCY': {'code': 0xFF, 'params': ['emergency_type']}
        }

    def _load_device_profiles(self):
        """Load Arduino device profiles and capabilities"""
        self.device_profiles = {
            'arduino_uno': {
                'pins': {
                    'led': [2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13],
                    'pwm': [3, 5, 6, 9, 10, 11],
                    'analog': ['A0', 'A1', 'A2', 'A3', 'A4', 'A5'],
                    'digital': list(range(2, 14))
                },
                'sensors_supported': ['temperature', 'humidity', 'light', 'motion'],
                'max_leds': 12,
                'pwm_channels': 6,
                'memory': 2048  # KB
            },
            'arduino_mega': {
                'pins': {
                    'led': list(range(2, 54)),
                    'pwm': [2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13],
                    'analog': ['A0', 'A1', 'A2', 'A3', 'A4', 'A5', 'A6', 'A7', 'A8', 'A9', 'A10', 'A11', 'A12', 'A13', 'A14', 'A15'],
                    'digital': list(range(2, 54))
                },
                'sensors_supported': ['temperature', 'humidity', 'light', 'motion', 'sound', 'vibration'],
                'max_leds': 52,
                'pwm_channels': 15,
                'memory': 8192  # KB
            },
            'arduino_nano': {
                'pins': {
                    'led': [2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13],
                    'pwm': [3, 5, 6, 9, 10, 11],
                    'analog': ['A0', 'A1', 'A2', 'A3', 'A4', 'A5', 'A6', 'A7'],
                    'digital': list(range(2, 14))
                },
                'sensors_supported': ['temperature', 'humidity', 'light', 'motion'],
                'max_leds': 12,
                'pwm_channels': 6,
                'memory': 2048  # KB
            }
        }

    def connect(self, port: str = None, baudrate: int = 115200) -> bool:
        """Connect to Arduino device"""
        try:
            if self.connected:
                logger.warning("Already connected to Arduino")
                return True
            
            # Find port if not specified
            if port is None:
                port = self._find_arduino_port()
                if port is None:
                    logger.error("No Arduino device found")
                    return False
            
            self.port = port
            self.baudrate = baudrate
            
            # Attempt connection
            logger.info(f"Connecting to Arduino on {port} with baudrate {baudrate}")
            
            self.serial_conn = serial.Serial(
                port=port,
                baudrate=baudrate,
                timeout=self.timeout,
                write_timeout=self.write_timeout,
                parity=serial.PARITY_NONE,
                stopbits=serial.STOPBITS_ONE,
                bytesize=serial.EIGHTBITS
            )
            
            # Wait for connection to establish
            time.sleep(2)
            
            # Test communication
            if self._test_connection():
                self.connected = True
                self._start_communication_threads()
                self._initialize_device()
                
                logger.info(f"Successfully connected to Arduino on {port}")
                self.stats['total_uptime'] = time.time()
                return True
            else:
                self.serial_conn.close()
                self.serial_conn = None
                logger.error("Failed to establish communication with Arduino")
                return False
                
        except serial.SerialException as e:
            logger.error(f"Serial connection error: {e}")
            return False
        except Exception as e:
            logger.error(f"Unexpected error during connection: {e}")
            return False

    def _find_arduino_port(self) -> Optional[str]:
        """Find Arduino port automatically"""
        try:
            ports = serial.tools.list_ports.comports()
            arduino_ports = []
            
            for port in ports:
                port_info = {
                    'device': port.device,
                    'description': port.description,
                    'hwid': port.hwid,
                    'manufacturer': port.manufacturer
                }
                
                # Check for Arduino identifiers
                if any(identifier in port.description.lower() for identifier in 
                       ['arduino', 'ch340', 'ft232', 'cp210']):
                    arduino_ports.append(port.device)
                    logger.info(f"Found potential Arduino: {port.device} - {port.description}")
                
                # Check by manufacturer
                if port.manufacturer and 'arduino' in port.manufacturer.lower():
                    arduino_ports.append(port.device)
                    logger.info(f"Found Arduino by manufacturer: {port.device} - {port.manufacturer}")
            
            # Prioritize ports
            if arduino_ports:
                # Prefer ports with 'Arduino' in description
                for port in arduino_ports:
                    port_obj = next(p for p in ports if p.device == port)
                    if 'arduino' in port_obj.description.lower():
                        logger.info(f"Selected Arduino port: {port}")
                        return port
                
                # Fall back to first found port
                logger.info(f"Selected first available port: {arduino_ports[0]}")
                return arduino_ports[0]
            
            logger.warning("No Arduino devices found")
            return None
            
        except Exception as e:
            logger.error(f"Error finding Arduino port: {e}")
            return None

    def _test_connection(self) -> bool:
        """Test communication with Arduino"""
        try:
            # Send test command
            test_command = self._encode_command('TEST', {'test_type': 'connection'})
            if self._send_raw_data(test_command):
                # Wait for response
                response = self._wait_for_response('TEST', timeout=3)
                if response and response.get('status') == 'success':
                    logger.info("Arduino connection test successful")
                    return True
            
            logger.warning("Arduino connection test failed")
            return False
            
        except Exception as e:
            logger.error(f"Connection test error: {e}")
            return False

    def _start_communication_threads(self):
        """Start communication threads"""
        self.running = True
        
        # Start read thread
        self.read_thread = threading.Thread(target=self._read_loop, daemon=True)
        self.read_thread.start()
        
        # Start write thread
        self.write_thread = threading.Thread(target=self._write_loop, daemon=True)
        self.write_thread.start()
        
        # Start monitor thread
        self.monitor_thread = threading.Thread(target=self._monitor_loop, daemon=True)
        self.monitor_thread.start()
        
        logger.info("Communication threads started")

    def _read_loop(self):
        """Main read loop for receiving data from Arduino"""
        logger.info("Starting Arduino read loop")
        
        while self.running and self.connected:
            try:
                if self.serial_conn and self.serial_conn.in_waiting > 0:
                    data = self.serial_conn.read_until(self.protocol['end_byte'])
                    if data:
                        self._process_received_data(data)
                
                time.sleep(0.01)  # Small delay to prevent CPU overload
                
            except serial.SerialException as e:
                logger.error(f"Serial read error: {e}")
                self._handle_communication_error()
                break
            except Exception as e:
                logger.error(f"Unexpected error in read loop: {e}")
                time.sleep(1)

    def _write_loop(self):
        """Main write loop for sending commands to Arduino"""
        logger.info("Starting Arduino write loop")
        
        while self.running and self.connected:
            try:
                # Get command from queue with timeout
                try:
                    command_data = self.command_queue.get(timeout=1)
                    command = command_data['command']
                    params = command_data.get('params', {})
                    priority = command_data.get('priority', 1)
                    
                    if self._send_command(command, params):
                        logger.debug(f"Command sent: {command}")
                    else:
                        logger.warning(f"Failed to send command: {command}")
                        
                except queue.Empty:
                    continue  # No commands in queue
                    
            except Exception as e:
                logger.error(f"Error in write loop: {e}")
                time.sleep(0.1)

    def _monitor_loop(self):
        """Monitor Arduino connection and health"""
        logger.info("Starting Arduino monitor loop")
        
        last_health_check = time.time()
        sensor_read_interval = 5  # seconds
        
        while self.running and self.connected:
            try:
                current_time = time.time()
                
                # Health check every 10 seconds
                if current_time - last_health_check >= 10:
                    self._check_device_health()
                    last_health_check = current_time
                
                # Read sensors based on configuration
                for sensor_type, config in self.sensor_config.items():
                    if config['enabled']:
                        # Simplified sensor reading - in practice, this would be more sophisticated
                        if current_time - self.device_state.get(f'last_{sensor_type}_read', 0) >= config['interval'] / 1000:
                            self.read_sensor(sensor_type)
                            self.device_state[f'last_{sensor_type}_read'] = current_time
                
                time.sleep(1)
                
            except Exception as e:
                logger.error(f"Error in monitor loop: {e}")
                time.sleep(5)

    def _process_received_data(self, data: bytes):
        """Process received data from Arduino"""
        try:
            # Decode the data
            decoded_data = self._decode_data(data)
            if decoded_data:
                self._handle_decoded_message(decoded_data)
                
        except Exception as e:
            logger.error(f"Error processing received data: {e}")

    def _encode_command(self, command: str, params: Dict[str, Any]) -> bytes:
        """Encode command for transmission to Arduino"""
        try:
            if command not in self.command_formats:
                logger.error(f"Unknown command: {command}")
                return b''
            
            command_info = self.command_formats[command]
            command_code = command_info['code']
            
            # Build parameter data
            param_data = bytearray()
            for param_name in command_info['params']:
                if param_name in params:
                    param_value = params[param_name]
                    param_bytes = self._encode_parameter(param_name, param_value)
                    param_data.extend(param_bytes)
            
            # Build packet
            packet = bytearray()
            packet.append(command_code)
            packet.extend(param_data)
            
            # Add checksum if enabled
            if self.protocol['checksum_enabled']:
                checksum = self._calculate_checksum(packet)
                packet.append(checksum)
            
            # Wrap with protocol bytes
            wrapped_packet = bytearray()
            wrapped_packet.extend(self.protocol['start_byte'])
            wrapped_packet.extend(self._escape_data(bytes(packet)))
            wrapped_packet.extend(self.protocol['end_byte'])
            
            return bytes(wrapped_packet)
            
        except Exception as e:
            logger.error(f"Error encoding command {command}: {e}")
            return b''

    def _decode_data(self, data: bytes) -> Optional[Dict]:
        """Decode data received from Arduino"""
        try:
            # Remove protocol bytes
            if data.startswith(self.protocol['start_byte']) and data.endswith(self.protocol['end_byte']):
                payload = data[len(self.protocol['start_byte']):-len(self.protocol['end_byte'])]
                unescaped_payload = self._unescape_data(payload)
                
                # Verify checksum if enabled
                if self.protocol['checksum_enabled']:
                    if len(unescaped_payload) < 1:
                        return None
                    
                    received_checksum = unescaped_payload[-1]
                    calculated_checksum = self._calculate_checksum(unescaped_payload[:-1])
                    
                    if received_checksum != calculated_checksum:
                        logger.warning("Checksum verification failed")
                        return None
                    
                    payload_data = unescaped_payload[:-1]
                else:
                    payload_data = unescaped_payload
                
                # Parse command code and parameters
                if len(payload_data) < 1:
                    return None
                
                command_code = payload_data[0]
                parameter_data = payload_data[1:]
                
                # Find command by code
                command_name = None
                for cmd, info in self.command_formats.items():
                    if info['code'] == command_code:
                        command_name = cmd
                        break
                
                if not command_name:
                    logger.warning(f"Unknown command code: {command_code}")
                    return None
                
                # Parse parameters
                params = self._decode_parameters(command_name, parameter_data)
                
                return {
                    'command': command_name,
                    'parameters': params,
                    'timestamp': datetime.now().isoformat()
                }
            
            return None
            
        except Exception as e:
            logger.error(f"Error decoding data: {e}")
            return None

    def _escape_data(self, data: bytes) -> bytes:
        """Escape special bytes in data"""
        escaped = bytearray()
        for byte in data:
            if byte in [ord(self.protocol['start_byte']), ord(self.protocol['end_byte']), ord(self.protocol['escape_byte'])]:
                escaped.append(ord(self.protocol['escape_byte']))
                escaped.append(byte ^ 0x20)  # XOR with 0x20 to escape
            else:
                escaped.append(byte)
        return bytes(escaped)

    def _unescape_data(self, data: bytes) -> bytes:
        """Unescape special bytes in data"""
        unescaped = bytearray()
        i = 0
        while i < len(data):
            if data[i] == ord(self.protocol['escape_byte']) and i + 1 < len(data):
                unescaped.append(data[i + 1] ^ 0x20)  # XOR with 0x20 to unescape
                i += 2
            else:
                unescaped.append(data[i])
                i += 1
        return bytes(unescaped)

    def _calculate_checksum(self, data: bytes) -> int:
        """Calculate simple checksum for data"""
        return sum(data) & 0xFF

    def _encode_parameter(self, param_name: str, param_value: Any) -> bytes:
        """Encode parameter value to bytes"""
        try:
            if isinstance(param_value, int):
                return struct.pack('>i', param_value)
            elif isinstance(param_value, float):
                return struct.pack('>f', param_value)
            elif isinstance(param_value, str):
                encoded = param_value.encode('utf-8')
                return struct.pack('>H', len(encoded)) + encoded
            elif isinstance(param_value, bool):
                return bytes([1 if param_value else 0])
            else:
                logger.warning(f"Unsupported parameter type: {type(param_value)}")
                return b''
        except Exception as e:
            logger.error(f"Error encoding parameter {param_name}: {e}")
            return b''

    def _decode_parameters(self, command: str, data: bytes) -> Dict[str, Any]:
        """Decode parameters from received data"""
        params = {}
        try:
            command_info = self.command_formats[command]
            param_definitions = command_info['params']
            
            offset = 0
            for param_name in param_definitions:
                if offset >= len(data):
                    break
                
                # Simple decoding - in practice, this would use the parameter definitions
                # For now, we'll use a simple approach
                if param_name in ['percentage', 'level', 'brightness', 'frequency']:
                    # Integer parameter
                    if offset + 4 <= len(data):
                        value = struct.unpack('>i', data[offset:offset+4])[0]
                        params[param_name] = value
                        offset += 4
                elif param_name in ['confidence']:
                    # Float parameter
                    if offset + 4 <= len(data):
                        value = struct.unpack('>f', data[offset:offset+4])[0]
                        params[param_name] = value
                        offset += 4
                elif param_name in ['color', 'mode', 'sensor_type', 'test_type', 'emergency_type']:
                    # String parameter
                    if offset + 2 <= len(data):
                        str_len = struct.unpack('>H', data[offset:offset+2])[0]
                        offset += 2
                        if offset + str_len <= len(data):
                            value = data[offset:offset+str_len].decode('utf-8', errors='ignore')
                            params[param_name] = value
                            offset += str_len
                else:
                    # Default to integer
                    if offset + 4 <= len(data):
                        value = struct.unpack('>i', data[offset:offset+4])[0]
                        params[param_name] = value
                        offset += 4
            
        except Exception as e:
            logger.error(f"Error decoding parameters for {command}: {e}")
        
        return params

    def _handle_decoded_message(self, message: Dict):
        """Handle decoded message from Arduino"""
        try:
            command = message['command']
            params = message['parameters']
            timestamp = message['timestamp']
            
            # Update last communication time
            self.device_state['last_communication'] = timestamp
            
            # Handle different command types
            if command == 'SYSTEM_STATUS':
                self._handle_system_status(params)
            elif command == 'SENSOR_READ':
                self._handle_sensor_data(params)
            elif command == 'TEST':
                self._handle_test_response(params)
            elif command == 'THREAT_DETECTED':
                self._handle_threat_detected(params)
            else:
                logger.debug(f"Received command: {command} with params: {params}")
            
            # Add to response queue for command handlers
            self.response_queue.put({
                'command': command,
                'params': params,
                'timestamp': timestamp
            })
            
            # Update statistics
            self.stats['responses_received'] += 1
            
        except Exception as e:
            logger.error(f"Error handling decoded message: {e}")

    def _handle_system_status(self, params: Dict):
        """Handle system status update from Arduino"""
        try:
            if 'firmware_version' in params:
                self.device_state['firmware_version'] = params['firmware_version']
            if 'hardware_model' in params:
                self.device_state['hardware_model'] = params['hardware_model']
            if 'system_health' in params:
                self.device_state['system_health'] = params['system_health']
            if 'free_memory' in params:
                self.device_state['free_memory'] = params['free_memory']
            
            logger.debug(f"System status updated: {self.device_state}")
            
        except Exception as e:
            logger.error(f"Error handling system status: {e}")

    def _handle_sensor_data(self, params: Dict):
        """Handle sensor data from Arduino"""
        try:
            sensor_type = params.get('sensor_type', 'unknown')
            value = params.get('value', 0)
            unit = params.get('unit', '')
            
            # Update sensor data
            if 'sensor_data' not in self.device_state:
                self.device_state['sensor_data'] = {}
            
            self.device_state['sensor_data'][sensor_type] = {
                'value': value,
                'unit': unit,
                'timestamp': datetime.now().isoformat()
            }
            
            # Add to sensor data queue
            self.sensor_data_queue.put({
                'sensor_type': sensor_type,
                'value': value,
                'unit': unit,
                'timestamp': datetime.now().isoformat()
            })
            
            logger.debug(f"Sensor data: {sensor_type} = {value} {unit}")
            
        except Exception as e:
            logger.error(f"Error handling sensor data: {e}")

    def _handle_test_response(self, params: Dict):
        """Handle test response from Arduino"""
        try:
            test_type = params.get('test_type', 'unknown')
            status = params.get('status', 'unknown')
            message = params.get('message', '')
            
            logger.info(f"Test {test_type} completed with status: {status} - {message}")
            
        except Exception as e:
            logger.error(f"Error handling test response: {e}")

    def _handle_threat_detected(self, params: Dict):
        """Handle threat detection alert from Arduino"""
        try:
            threat_type = params.get('threat_type', 'unknown')
            confidence = params.get('confidence', 0)
            severity = params.get('severity', 'medium')
            
            logger.warning(f"Threat detected: {threat_type} (confidence: {confidence}, severity: {severity})")
            
            # Update statistics
            self.stats['threat_alerts_triggered'] += 1
            
            # Trigger threat response
            self._trigger_threat_response(severity, threat_type)
            
        except Exception as e:
            logger.error(f"Error handling threat detection: {e}")

    def _trigger_threat_response(self, severity: str, threat_type: str):
        """Trigger hardware response for threat detection"""
        try:
            if severity in self.threat_response_config:
                response_config = self.threat_response_config[severity]
                
                # Control LED
                self.control_led(
                    color=response_config['led'].value,
                    brightness=100,
                    pattern='blink_fast' if severity in ['high', 'critical'] else 'solid'
                )
                
                # Control buzzer
                self.control_buzzer(
                    mode=response_config['buzzer'].value,
                    frequency=1000 if severity == 'critical' else 500,
                    duration=5000 if severity == 'critical' else 2000
                )
                
                logger.info(f"Triggered {severity} threat response for {threat_type}")
                
        except Exception as e:
            logger.error(f"Error triggering threat response: {e}")

    def _send_raw_data(self, data: bytes) -> bool:
        """Send raw data to Arduino"""
        try:
            if self.serial_conn and self.connected:
                bytes_written = self.serial_conn.write(data)
                self.serial_conn.flush()
                return bytes_written == len(data)
            return False
        except Exception as e:
            logger.error(f"Error sending raw data: {e}")
            self._handle_communication_error()
            return False

    def _send_command(self, command: str, params: Dict) -> bool:
        """Send command to Arduino"""
        try:
            encoded_command = self._encode_command(command, params)
            if encoded_command:
                success = self._send_raw_data(encoded_command)
                if success:
                    # Add to command history
                    self._add_to_command_history(command, params)
                    self.stats['commands_sent'] += 1
                return success
            return False
        except Exception as e:
            logger.error(f"Error sending command {command}: {e}")
            return False

    def _add_to_command_history(self, command: str, params: Dict):
        """Add command to history"""
        history_entry = {
            'timestamp': datetime.now().isoformat(),
            'command': command,
            'params': params,
            'success': True
        }
        
        self.command_history.append(history_entry)
        
        # Trim history if too large
        if len(self.command_history) > self.max_history_size:
            self.command_history = self.command_history[-self.max_history_size:]

    def _wait_for_response(self, expected_command: str, timeout: float = 5) -> Optional[Dict]:
        """Wait for specific response from Arduino"""
        try:
            start_time = time.time()
            while time.time() - start_time < timeout:
                try:
                    response = self.response_queue.get(timeout=0.1)
                    if response['command'] == expected_command:
                        return response
                except queue.Empty:
                    continue
            return None
        except Exception as e:
            logger.error(f"Error waiting for response: {e}")
            return None

    def _check_device_health(self):
        """Check Arduino device health"""
        try:
            # Send health check command
            self.command_queue.put({
                'command': 'SYSTEM_STATUS',
                'params': {},
                'priority': 1
            })
            
            # Check last communication time
            last_comm = self.device_state.get('last_communication')
            if last_comm:
                last_comm_dt = datetime.fromisoformat(last_comm)
                time_since_comm = (datetime.now() - last_comm_dt).total_seconds()
                
                if time_since_comm > 30:  # 30 seconds without communication
                    logger.warning(f"No communication from Arduino for {time_since_comm:.1f} seconds")
                    self.device_state['system_health'] = 'COMMUNICATION_ERROR'
                else:
                    self.device_state['system_health'] = 'HEALTHY'
            else:
                self.device_state['system_health'] = 'UNKNOWN'
                
        except Exception as e:
            logger.error(f"Error checking device health: {e}")

    def _handle_communication_error(self):
        """Handle communication errors with Arduino"""
        try:
            logger.error("Communication error with Arduino")
            self.connected = False
            self.stats['communication_errors'] += 1
            
            if self.auto_reconnect:
                self._attempt_reconnect()
                
        except Exception as e:
            logger.error(f"Error handling communication error: {e}")

    def _attempt_reconnect(self):
        """Attempt to reconnect to Arduino"""
        try:
            if self.stats['reconnect_attempts'] >= self.max_reconnect_attempts:
                logger.error("Max reconnect attempts reached")
                return False
            
            self.stats['reconnect_attempts'] += 1
            logger.info(f"Attempting to reconnect to Arduino (attempt {self.stats['reconnect_attempts']})")
            
            time.sleep(self.reconnect_delay)
            
            if self.connect(self.port, self.baudrate):
                logger.info("Successfully reconnected to Arduino")
                self.stats['reconnect_attempts'] = 0
                return True
            else:
                logger.warning(f"Reconnection attempt {self.stats['reconnect_attempts']} failed")
                return False
                
        except Exception as e:
            logger.error(f"Error during reconnect attempt: {e}")
            return False

    def _initialize_device(self):
        """Initialize Arduino device settings"""
        try:
            # Send initialization commands
            commands = [
                {'command': 'SYSTEM_STATUS', 'params': {}},
                {'command': 'LED_CONTROL', 'params': {'color': 'OFF', 'brightness': 0, 'pattern': 'solid'}},
                {'command': 'BUZZER_CONTROL', 'params': {'mode': 'OFF', 'frequency': 0, 'duration': 0}}
            ]
            
            for cmd in commands:
                self.command_queue.put(cmd)
                time.sleep(0.1)
            
            logger.info("Arduino initialization commands sent")
            
        except Exception as e:
            logger.error(f"Error initializing device: {e}")

    # Public API Methods
    def is_connected(self) -> bool:
        """Check if Arduino is connected"""
        return self.connected

    def scan_started(self):
        """Notify Arduino that scan has started"""
        self.command_queue.put({
            'command': 'SCAN_START',
            'params': {},
            'priority': 2
        })

    def scan_progress(self, percentage: int):
        """Update scan progress on Arduino"""
        self.command_queue.put({
            'command': 'SCAN_PROGRESS',
            'params': {'percentage': percentage},
            'priority': 2
        })

    def scan_completed(self, threat_level: int):
        """Notify Arduino that scan has completed"""
        self.command_queue.put({
            'command': 'SCAN_COMPLETE',
            'params': {'threat_level': threat_level},
            'priority': 2
        })

    def update_threat_level(self, threat_level: int):
        """Update threat level on Arduino"""
        self.command_queue.put({
            'command': 'THREAT_LEVEL',
            'params': {'level': threat_level},
            'priority': 3
        })

    def control_led(self, color: str, brightness: int = 100, pattern: str = 'solid'):
        """Control Arduino LED"""
        self.command_queue.put({
            'command': 'LED_CONTROL',
            'params': {
                'color': color,
                'brightness': brightness,
                'pattern': pattern
            },
            'priority': 1
        })
        
        # Update device state
        self.device_state['led_color'] = color

    def control_buzzer(self, mode: str, frequency: int = 500, duration: int = 1000):
        """Control Arduino buzzer"""
        self.command_queue.put({
            'command': 'BUZZER_CONTROL',
            'params': {
                'mode': mode,
                'frequency': frequency,
                'duration': duration
            },
            'priority': 1
        })
        
        # Update device state
        self.device_state['buzzer_mode'] = mode

    def read_sensor(self, sensor_type: str):
        """Read data from specific sensor"""
        self.command_queue.put({
            'command': 'SENSOR_READ',
            'params': {'sensor_type': sensor_type},
            'priority': 1
        })

    def test_connection(self) -> bool:
        """Test Arduino connection"""
        try:
            self.command_queue.put({
                'command': 'TEST',
                'params': {'test_type': 'connection'},
                'priority': 3
            })
            
            response = self._wait_for_response('TEST', timeout=5)
            return response is not None and response.get('parameters', {}).get('status') == 'success'
            
        except Exception as e:
            logger.error(f"Error testing connection: {e}")
            return False

    def calibrate_sensor(self, sensor_type: str) -> bool:
        """Calibrate specific sensor"""
        try:
            self.command_queue.put({
                'command': 'CALIBRATE',
                'params': {'sensor_type': sensor_type},
                'priority': 2
            })
            
            return True
        except Exception as e:
            logger.error(f"Error calibrating sensor: {e}")
            return False

    def emergency_stop(self):
        """Trigger emergency stop on Arduino"""
        try:
            self.command_queue.put({
                'command': 'EMERGENCY',
                'params': {'emergency_type': 'stop'},
                'priority': 4  # Highest priority
            })
            
            logger.warning("Emergency stop command sent to Arduino")
        except Exception as e:
            logger.error(f"Error sending emergency stop: {e}")

    def get_device_state(self) -> Dict:
        """Get current Arduino device state"""
        return self.device_state.copy()

    def get_statistics(self) -> Dict:
        """Get communication statistics"""
        stats = self.stats.copy()
        
        # Calculate uptime
        if self.connected and self.stats['total_uptime'] > 0:
            stats['current_uptime'] = time.time() - self.stats['total_uptime']
        else:
            stats['current_uptime'] = 0
        
        return stats

    def get_command_history(self, limit: int = 50) -> List[Dict]:
        """Get command history"""
        return self.command_history[-limit:] if self.command_history else []

    def get_sensor_data(self, sensor_type: str = None) -> Dict:
        """Get sensor data"""
        if sensor_type:
            return self.device_state.get('sensor_data', {}).get(sensor_type, {})
        else:
            return self.device_state.get('sensor_data', {})

    def disconnect(self):
        """Disconnect from Arduino"""
        try:
            self.running = False
            self.connected = False
            
            # Stop all threads
            if self.read_thread:
                self.read_thread.join(timeout=2)
            if self.write_thread:
                self.write_thread.join(timeout=2)
            if self.monitor_thread:
                self.monitor_thread.join(timeout=2)
            
            # Close serial connection
            if self.serial_conn:
                self.serial_conn.close()
                self.serial_conn = None
            
            logger.info("Disconnected from Arduino")
            
        except Exception as e:
            logger.error(f"Error during disconnect: {e}")

    def cleanup(self):
        """Cleanup resources"""
        try:
            self.disconnect()
            logger.info("Arduino Controller cleanup completed")
        except Exception as e:
            logger.error(f"Error during Arduino Controller cleanup: {e}")

# Singleton instance
arduino_controller_instance = AdvancedArduinoController()

def get_arduino_controller() -> AdvancedArduinoController:
    """Get the Arduino controller instance"""
    return arduino_controller_instance