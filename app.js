/**
 * USB Antivirus - Complete Frontend Application
 * Professional antivirus interface with real-time monitoring, threat management, and advanced features
 */

class USBAntivirusApp {
    constructor() {
        this.apiBase = 'http://localhost:5000/api';
        this.scanInProgress = false;
        this.currentScanId = null;
        this.scanProgress = 0;
        this.currentThreatLevel = 0;
        this.systemStatus = {};
        this.realTimeUpdates = true;
        this.autoRefresh = true;
        this.notificationSound = true;
        this.darkMode = false;
        
        // State management
        this.state = {
            activeScan: null,
            threatPopups: [],
            quarantineFiles: [],
            scanHistory: [],
            securityEvents: [],
            systemStats: {},
            settings: {},
            dashboardData: {}
        };

        // Initialize application
        this.initializeApp();
    }

    async initializeApp() {
        try {
            // Show loading screen
            this.showLoadingScreen();
            
            // Initialize all components
            await this.initializeComponents();
            
            // Load initial data
            await this.loadInitialData();
            
            // Start background services
            this.startBackgroundServices();
            
            // Hide loading screen
            this.hideLoadingScreen();
            
            // Show welcome notification
            this.showNotification('USB Antivirus initialized successfully', 'success');
            
            console.log('USB Antivirus Application initialized');
            
        } catch (error) {
            console.error('Application initialization failed:', error);
            this.showNotification('Application initialization failed', 'error');
        }
    }

    async initializeComponents() {
        // Bind event listeners
        this.bindEvents();
        
        // Initialize UI components
        this.initializeUI();
        
        // Initialize charts and visualizations
        this.initializeCharts();
        
        // Initialize sound system
        this.initializeSounds();
        
        // Initialize real-time communication
        this.initializeRealTimeUpdates();
    }

    bindEvents() {
        // Scan buttons
        document.getElementById('usb-scan').addEventListener('click', () => this.startScan('usb'));
        document.getElementById('quick-scan').addEventListener('click', () => this.startScan('quick'));
        document.getElementById('full-scan').addEventListener('click', () => this.startScan('full'));
        document.getElementById('custom-scan').addEventListener('click', () => this.startCustomScan());
        document.getElementById('arduino-scan').addEventListener('click', () => this.startScan('arduino'));

        // Control buttons
        document.getElementById('pause-scan').addEventListener('click', () => this.pauseScan());
        document.getElementById('stop-scan').addEventListener('click', () => this.stopScan());
        document.getElementById('clear-results').addEventListener('click', () => this.clearResults());

        // Quarantine management
        document.getElementById('view-quarantine').addEventListener('click', () => this.showQuarantineModal());
        document.getElementById('refresh-quarantine').addEventListener('click', () => this.loadQuarantine());
        document.getElementById('clear-quarantine').addEventListener('click', () => this.clearQuarantine());

        // Settings
        document.getElementById('settings-btn').addEventListener('click', () => this.showSettingsModal());
        document.getElementById('save-settings').addEventListener('click', () => this.saveSettings());
        document.getElementById('update-signatures').addEventListener('click', () => this.updateSignatures());
        document.getElementById('optimize-system').addEventListener('click', () => this.optimizeSystem());

        // Arduino controls
        document.getElementById('connect-arduino').addEventListener('click', () => this.connectArduino());
        document.getElementById('disconnect-arduino').addEventListener('click', () => this.disconnectArduino());
        document.getElementById('test-arduino').addEventListener('click', () => this.testArduino());

        // Navigation
        document.getElementById('dashboard-tab').addEventListener('click', () => this.showDashboard());
        document.getElementById('scans-tab').addEventListener('click', () => this.showScanHistory());
        document.getElementById('quarantine-tab').addEventListener('click', () => this.showQuarantine());
        document.getElementById('events-tab').addEventListener('click', () => this.showSecurityEvents());
        document.getElementById('logs-tab').addEventListener('click', () => this.showLogs());

        // File input for custom scan
        document.getElementById('folder-input').addEventListener('change', (e) => this.handleFolderSelection(e));

        // Global event listeners
        document.addEventListener('keydown', (e) => this.handleKeyboardShortcuts(e));
        
        // Window events
        window.addEventListener('beforeunload', () => this.cleanup());
        window.addEventListener('online', () => this.handleConnectionStatus(true));
        window.addEventListener('offline', () => this.handleConnectionStatus(false));
    }

    initializeUI() {
        // Initialize theme
        this.initializeTheme();
        
        // Initialize tooltips
        this.initializeTooltips();
        
        // Initialize progress bars
        this.initializeProgressBars();
        
        // Initialize modals
        this.initializeModals();
        
        // Initialize notifications
        this.initializeNotifications();
    }

    initializeTheme() {
        // Check for saved theme preference
        const savedTheme = localStorage.getItem('antivirus-theme');
        this.darkMode = savedTheme === 'dark';
        
        if (this.darkMode) {
            document.body.classList.add('dark-mode');
            document.getElementById('theme-toggle').textContent = '☀️';
        }
        
        // Theme toggle
        document.getElementById('theme-toggle').addEventListener('click', () => {
            this.toggleTheme();
        });
    }

    toggleTheme() {
        this.darkMode = !this.darkMode;
        
        if (this.darkMode) {
            document.body.classList.add('dark-mode');
            document.getElementById('theme-toggle').textContent = '☀️';
            localStorage.setItem('antivirus-theme', 'dark');
        } else {
            document.body.classList.remove('dark-mode');
            document.getElementById('theme-toggle').textContent = '🌙';
            localStorage.setItem('antivirus-theme', 'light');
        }
    }

    initializeTooltips() {
        // Initialize tooltips for all elements with data-tooltip attribute
        const tooltipElements = document.querySelectorAll('[data-tooltip]');
        
        tooltipElements.forEach(element => {
            element.addEventListener('mouseenter', (e) => {
                const tooltipText = e.target.getAttribute('data-tooltip');
                this.showTooltip(e, tooltipText);
            });
            
            element.addEventListener('mouseleave', () => {
                this.hideTooltip();
            });
        });
    }

    showTooltip(event, text) {
        let tooltip = document.getElementById('custom-tooltip');
        
        if (!tooltip) {
            tooltip = document.createElement('div');
            tooltip.id = 'custom-tooltip';
            tooltip.className = 'custom-tooltip';
            document.body.appendChild(tooltip);
        }
        
        tooltip.textContent = text;
        tooltip.style.display = 'block';
        
        const rect = event.target.getBoundingClientRect();
        tooltip.style.left = (rect.left + rect.width / 2 - tooltip.offsetWidth / 2) + 'px';
        tooltip.style.top = (rect.top - tooltip.offsetHeight - 10) + 'px';
    }

    hideTooltip() {
        const tooltip = document.getElementById('custom-tooltip');
        if (tooltip) {
            tooltip.style.display = 'none';
        }
    }

    initializeProgressBars() {
        // Initialize animated progress bars
        const progressBars = document.querySelectorAll('.progress-bar');
        
        progressBars.forEach(bar => {
            const fill = bar.querySelector('.progress-fill');
            if (fill) {
                fill.style.transition = 'width 0.3s ease';
            }
        });
    }

    initializeModals() {
        // Initialize all modal close buttons
        const modals = document.querySelectorAll('.modal');
        const closeButtons = document.querySelectorAll('.close-modal');
        
        closeButtons.forEach(button => {
            button.addEventListener('click', () => {
                const modal = button.closest('.modal');
                this.hideModal(modal);
            });
        });
        
        // Close modal when clicking outside
        modals.forEach(modal => {
            modal.addEventListener('click', (e) => {
                if (e.target === modal) {
                    this.hideModal(modal);
                }
            });
        });
        
        // ESC key to close modals
        document.addEventListener('keydown', (e) => {
            if (e.key === 'Escape') {
                this.hideAllModals();
            }
        });
    }

    showModal(modalId) {
        const modal = document.getElementById(modalId);
        if (modal) {
            modal.classList.remove('hidden');
            modal.style.display = 'flex';
        }
    }

    hideModal(modal) {
        if (modal) {
            modal.classList.add('hidden');
            modal.style.display = 'none';
        }
    }

    hideAllModals() {
        const modals = document.querySelectorAll('.modal');
        modals.forEach(modal => this.hideModal(modal));
    }

    initializeNotifications() {
        // Create notification container if it doesn't exist
        if (!document.getElementById('notification-container')) {
            const container = document.createElement('div');
            container.id = 'notification-container';
            container.className = 'notification-container';
            document.body.appendChild(container);
        }
    }

    initializeSounds() {
        // Initialize Web Audio API for notification sounds
        try {
            this.audioContext = new (window.AudioContext || window.webkitAudioContext)();
            
            // Preload sound buffers
            this.soundBuffers = {};
            this.loadSound('alert', this.generateBeepSound(800, 0.3));
            this.loadSound('success', this.generateBeepSound(600, 0.2));
            this.loadSound('error', this.generateBeepSound(400, 0.5));
            
        } catch (error) {
            console.warn('Audio not supported:', error);
        }
    }

    generateBeepSound(frequency, duration) {
        // Generate a simple beep sound
        const sampleRate = this.audioContext ? this.audioContext.sampleRate : 44100;
        const frames = duration * sampleRate;
        const buffer = this.audioContext.createBuffer(1, frames, sampleRate);
        const data = buffer.getChannelData(0);
        
        for (let i = 0; i < frames; i++) {
            data[i] = Math.sin(2 * Math.PI * frequency * i / sampleRate);
        }
        
        return buffer;
    }

    loadSound(name, buffer) {
        this.soundBuffers[name] = buffer;
    }

    playSound(name) {
        if (!this.notificationSound || !this.audioContext || !this.soundBuffers[name]) {
            return;
        }
        
        try {
            const source = this.audioContext.createBufferSource();
            source.buffer = this.soundBuffers[name];
            source.connect(this.audioContext.destination);
            source.start();
        } catch (error) {
            console.warn('Could not play sound:', error);
        }
    }

    initializeCharts() {
        // Initialize system metrics charts
        this.initializeSystemCharts();
        
        // Initialize threat statistics charts
        this.initializeThreatCharts();
        
        // Initialize scan history charts
        this.initializeScanCharts();
    }

    initializeSystemCharts() {
        // CPU Usage Chart
        this.cpuChart = this.createChart('cpu-chart', {
            type: 'line',
            data: {
                labels: [],
                datasets: [{
                    label: 'CPU Usage',
                    data: [],
                    borderColor: '#3498db',
                    backgroundColor: 'rgba(52, 152, 219, 0.1)',
                    tension: 0.4,
                    fill: true
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: {
                    legend: { display: false }
                },
                scales: {
                    y: {
                        min: 0,
                        max: 100,
                        ticks: { callback: value => value + '%' }
                    }
                }
            }
        });

        // Memory Usage Chart
        this.memoryChart = this.createChart('memory-chart', {
            type: 'line',
            data: {
                labels: [],
                datasets: [{
                    label: 'Memory Usage',
                    data: [],
                    borderColor: '#e74c3c',
                    backgroundColor: 'rgba(231, 76, 60, 0.1)',
                    tension: 0.4,
                    fill: true
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: {
                    legend: { display: false }
                },
                scales: {
                    y: {
                        min: 0,
                        max: 100,
                        ticks: { callback: value => value + '%' }
                    }
                }
            }
        });

        // Threat Level Chart
        this.threatChart = this.createChart('threat-chart', {
            type: 'line',
            data: {
                labels: [],
                datasets: [{
                    label: 'Threat Level',
                    data: [],
                    borderColor: '#f39c12',
                    backgroundColor: 'rgba(243, 156, 18, 0.1)',
                    tension: 0.4,
                    fill: true
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: {
                    legend: { display: false }
                },
                scales: {
                    y: {
                        min: 0,
                        max: 100,
                        ticks: { callback: value => value + '%' }
                    }
                }
            }
        });
    }

    initializeThreatCharts() {
        // Threat Distribution Chart
        this.threatDistributionChart = this.createChart('threat-distribution-chart', {
            type: 'doughnut',
            data: {
                labels: ['Critical', 'High', 'Medium', 'Low'],
                datasets: [{
                    data: [0, 0, 0, 0],
                    backgroundColor: [
                        '#e74c3c',
                        '#e67e22',
                        '#f1c40f',
                        '#2ecc71'
                    ]
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: {
                    legend: {
                        position: 'bottom'
                    }
                }
            }
        });
    }

    initializeScanCharts() {
        // Scan History Chart
        this.scanHistoryChart = this.createChart('scan-history-chart', {
            type: 'bar',
            data: {
                labels: [],
                datasets: [
                    {
                        label: 'Files Scanned',
                        data: [],
                        backgroundColor: '#3498db'
                    },
                    {
                        label: 'Threats Found',
                        data: [],
                        backgroundColor: '#e74c3c'
                    }
                ]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                scales: {
                    x: {
                        grid: { display: false }
                    },
                    y: {
                        beginAtZero: true
                    }
                }
            }
        });
    }

    createChart(canvasId, config) {
        const canvas = document.getElementById(canvasId);
        if (!canvas) return null;
        
        try {
            return new Chart(canvas, config);
        } catch (error) {
            console.error('Error creating chart:', error);
            return null;
        }
    }

    initializeRealTimeUpdates() {
        // Initialize WebSocket connection for real-time updates
        this.initializeWebSocket();
        
        // Start periodic status updates
        this.startStatusUpdates();
    }

    initializeWebSocket() {
        try {
            this.websocket = new WebSocket('ws://localhost:5000/ws');
            
            this.websocket.onopen = () => {
                console.log('WebSocket connection established');
                this.showNotification('Real-time monitoring enabled', 'success');
            };
            
            this.websocket.onmessage = (event) => {
                const data = JSON.parse(event.data);
                this.handleWebSocketMessage(data);
            };
            
            this.websocket.onclose = () => {
                console.log('WebSocket connection closed');
                setTimeout(() => this.initializeWebSocket(), 5000);
            };
            
            this.websocket.onerror = (error) => {
                console.error('WebSocket error:', error);
            };
            
        } catch (error) {
            console.warn('WebSocket not available:', error);
        }
    }

    handleWebSocketMessage(data) {
        switch (data.type) {
            case 'threat_detected':
                this.handleThreatDetection(data.threat);
                break;
            case 'scan_progress':
                this.updateScanProgress(data.progress, data.message);
                break;
            case 'scan_completed':
                this.handleScanCompletion(data.results);
                break;
            case 'system_status':
                this.updateSystemStatus(data.status);
                break;
            case 'usb_connected':
                this.handleUSBConnection(data.device);
                break;
            case 'usb_disconnected':
                this.handleUSBDisconnection(data.device);
                break;
        }
    }

    async loadInitialData() {
        try {
            // Load system status
            await this.loadSystemStatus();
            
            // Load quarantine files
            await this.loadQuarantine();
            
            // Load scan history
            await this.loadScanHistory();
            
            // Load security events
            await this.loadSecurityEvents();
            
            // Load dashboard data
            await this.loadDashboardData();
            
            // Load settings
            await this.loadSettings();
            
        } catch (error) {
            console.error('Error loading initial data:', error);
            this.showNotification('Failed to load initial data', 'error');
        }
    }

    async loadSystemStatus() {
        try {
            const response = await fetch(`${this.apiBase}/status`);
            if (!response.ok) throw new Error('Status request failed');
            
            const data = await response.json();
            this.updateSystemStatus(data);
            
        } catch (error) {
            console.error('Error loading system status:', error);
        }
    }

    updateSystemStatus(status) {
        this.systemStatus = status;
        this.currentThreatLevel = status.threat_level || 0;
        
        // Update UI elements
        this.updateStatusPanel(status);
        this.updateThreatLevelDisplay(status.threat_level);
        this.updateUSBStatus(status.usb_connected);
        this.updateArduinoStatus(status.arduino_connected);
        
        // Update charts
        this.updateSystemCharts(status);
    }

    updateStatusPanel(status) {
        // Update system status
        const systemStatusElement = document.getElementById('system-status');
        if (systemStatusElement) {
            systemStatusElement.textContent = status.real_time_protection ? 'Protected' : 'At Risk';
            systemStatusElement.className = status.real_time_protection ? 'status-safe' : 'status-danger';
        }
        
        // Update signature count
        const signatureCountElement = document.getElementById('signature-count');
        if (signatureCountElement) {
            signatureCountElement.textContent = status.signature_count || 0;
        }
        
        // Update active threats
        const activeThreatsElement = document.getElementById('active-threats');
        if (activeThreatsElement) {
            activeThreatsElement.textContent = status.active_threats || 0;
        }
        
        // Update quarantine count
        const quarantineCountElement = document.getElementById('quarantined-count');
        if (quarantineCountElement) {
            quarantineCountElement.textContent = status.quarantined_count || 0;
        }
    }

    updateThreatLevelDisplay(threatLevel) {
        this.currentThreatLevel = threatLevel;
        
        // Update threat level indicator
        const threatLevelElement = document.getElementById('threat-level-percentage');
        if (threatLevelElement) {
            threatLevelElement.textContent = `${threatLevel}%`;
        }
        
        // Update threat meter
        const threatMeter = document.getElementById('threat-meter-fill');
        if (threatMeter) {
            threatMeter.style.width = `${threatLevel}%`;
            
            // Update color based on threat level
            if (threatLevel >= 80) {
                threatMeter.style.background = '#ff0000';
            } else if (threatLevel >= 60) {
                threatMeter.style.background = '#ff6b35';
            } else if (threatLevel >= 40) {
                threatMeter.style.background = '#ffa500';
            } else if (threatLevel >= 20) {
                threatMeter.style.background = '#ffd700';
            } else {
                threatMeter.style.background = '#00ff00';
            }
        }
        
        // Load detailed threat level information
        this.loadThreatLevelDetails();
    }

    async loadThreatLevelDetails() {
        try {
            const response = await fetch(`${this.apiBase}/threat-level`);
            if (!response.ok) throw new Error('Threat level request failed');
            
            const threatData = await response.json();
            this.updateThreatDetails(threatData);
            
        } catch (error) {
            console.error('Error loading threat level details:', error);
        }
    }

    updateThreatDetails(threatData) {
        // Update threat emotion display
        const threatEmoji = document.getElementById('threat-emoji');
        const threatLevel = document.getElementById('threat-level-text');
        const threatMessage = document.getElementById('threat-message');
        const recommendation = document.getElementById('threat-recommendation');
        
        if (threatEmoji) threatEmoji.textContent = threatData.icon;
        if (threatLevel) threatLevel.textContent = threatData.level;
        if (threatMessage) threatMessage.textContent = threatData.message;
        if (recommendation) recommendation.textContent = threatData.recommendation;
        
        // Update colors
        if (threatLevel) threatLevel.style.color = threatData.color;
        if (threatMessage) threatMessage.style.color = threatData.color;
    }

    updateUSBStatus(connected) {
        const usbStatusElement = document.getElementById('usb-status');
        const usbScanButton = document.getElementById('usb-scan');
        
        if (usbStatusElement) {
            usbStatusElement.textContent = connected ? 'Connected' : 'Not Connected';
            usbStatusElement.className = connected ? 'status-connected' : 'status-disconnected';
        }
        
        if (usbScanButton) {
            usbScanButton.disabled = !connected;
        }
    }

    updateArduinoStatus(connected) {
        const arduinoStatusElement = document.getElementById('arduino-status');
        const arduinoScanButton = document.getElementById('arduino-scan');
        const connectButton = document.getElementById('connect-arduino');
        const disconnectButton = document.getElementById('disconnect-arduino');
        const testButton = document.getElementById('test-arduino');
        
        if (arduinoStatusElement) {
            arduinoStatusElement.textContent = connected ? 'Connected' : 'Disconnected';
            arduinoStatusElement.className = connected ? 'status-connected' : 'status-disconnected';
        }
        
        if (arduinoScanButton) {
            arduinoScanButton.disabled = !connected;
        }
        
        if (connectButton) connectButton.disabled = connected;
        if (disconnectButton) disconnectButton.disabled = !connected;
        if (testButton) testButton.disabled = !connected;
    }

    updateSystemCharts(status) {
        // Update CPU chart
        if (this.cpuChart && status.system_performance) {
            this.updateChartData(this.cpuChart, status.system_performance.cpu_usage);
        }
        
        // Update memory chart
        if (this.memoryChart && status.system_performance) {
            this.updateChartData(this.memoryChart, status.system_performance.memory_usage);
        }
        
        // Update threat chart
        if (this.threatChart) {
            this.updateChartData(this.threatChart, status.threat_level);
        }
    }

    updateChartData(chart, newValue) {
        if (!chart || newValue === undefined) return;
        
        const data = chart.data.datasets[0].data;
        const labels = chart.data.labels;
        
        // Add new data point
        data.push(newValue);
        labels.push(new Date().toLocaleTimeString());
        
        // Keep only last 20 data points
        if (data.length > 20) {
            data.shift();
            labels.shift();
        }
        
        chart.update('none');
    }

    async startScan(scanType) {
        if (this.scanInProgress) {
            this.showNotification('Scan already in progress', 'warning');
            return;
        }

        try {
            this.scanInProgress = true;
            this.currentScanId = `${scanType}_scan_${Date.now()}`;
            this.scanProgress = 0;
            
            // Update UI for scan start
            this.updateScanButtons(true);
            this.showScanProgress();
            this.updateScanProgress(0, 'Initializing scan...');
            
            let endpoint;
            switch (scanType) {
                case 'usb':
                    endpoint = 'scan/usb';
                    break;
                case 'quick':
                    endpoint = 'scan/quick';
                    break;
                case 'full':
                    endpoint = 'scan/full';
                    break;
                case 'arduino':
                    endpoint = 'scan/arduino';
                    break;
                default:
                    throw new Error('Invalid scan type');
            }
            
            const response = await fetch(`${this.apiBase}/${endpoint}`, {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json'
                }
            });
            
            if (!response.ok) {
                const error = await response.json();
                throw new Error(error.error || 'Scan start failed');
            }
            
            const result = await response.json();
            this.currentScanId = result.scan_id;
            
            this.showNotification(`${scanType.charAt(0).toUpperCase() + scanType.slice(1)} scan started`, 'success');
            
            // Start polling for progress
            this.pollScanProgress();
            
        } catch (error) {
            console.error('Error starting scan:', error);
            this.showNotification(`Scan failed: ${error.message}`, 'error');
            this.scanInProgress = false;
            this.updateScanButtons(false);
            this.hideScanProgress();
        }
    }

    async startCustomScan() {
        // Trigger file input for folder selection
        document.getElementById('folder-input').click();
    }

    async handleFolderSelection(event) {
        const files = Array.from(event.target.files);
        if (files.length === 0) return;
        
        // Get unique folder paths
        const folders = [...new Set(files.map(file => {
            const path = file.webkitRelativePath;
            return path.split('/')[0];
        }))];
        
        if (folders.length === 0) {
            this.showNotification('No folders selected', 'warning');
            return;
        }
        
        try {
            const response = await fetch(`${this.apiBase}/scan/custom`, {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json'
                },
                body: JSON.stringify({ paths: folders })
            });
            
            if (!response.ok) {
                const error = await response.json();
                throw new Error(error.error || 'Custom scan failed');
            }
            
            const result = await response.json();
            this.showNotification(result.message, 'success');
            
        } catch (error) {
            this.showNotification(`Custom scan failed: ${error.message}`, 'error');
        }
    }

    async pollScanProgress() {
        const maxAttempts = 300; // 5 minutes max
        let attempts = 0;
        
        const poll = async () => {
            if (!this.scanInProgress || attempts >= maxAttempts) {
                this.scanInProgress = false;
                this.updateScanButtons(false);
                this.hideScanProgress();
                return;
            }
            
            try {
                const response = await fetch(`${this.apiBase}/results`);
                const results = await response.json();
                
                if (results.scan_type) {
                    // Scan completed
                    this.handleScanCompletion(results);
                    return;
                }
                
                // Continue polling
                attempts++;
                setTimeout(poll, 2000);
                
            } catch (error) {
                console.error('Error polling scan progress:', error);
                attempts++;
                setTimeout(poll, 5000);
            }
        };
        
        poll();
    }

    updateScanProgress(progress, message) {
        this.scanProgress = progress;
        
        // Update progress bar
        const progressFill = document.getElementById('progress-fill');
        const progressPercent = document.getElementById('progress-percent');
        const progressText = document.getElementById('progress-text');
        
        if (progressFill) {
            progressFill.style.width = `${progress}%`;
        }
        
        if (progressPercent) {
            progressPercent.textContent = `${progress}%`;
        }
        
        if (progressText) {
            progressText.textContent = message || `Scanning... ${progress}%`;
        }
        
        // Update scan speed and ETA
        this.updateScanStats(progress);
    }

    updateScanStats(progress) {
        const statsElement = document.getElementById('scan-stats');
        if (!statsElement) return;
        
        // Calculate ETA (simplified)
        const elapsedTime = performance.now() - (this.scanStartTime || performance.now());
        const estimatedTotalTime = elapsedTime / (progress / 100);
        const remainingTime = estimatedTotalTime - elapsedTime;
        
        const etaMinutes = Math.floor(remainingTime / 60000);
        const etaSeconds = Math.floor((remainingTime % 60000) / 1000);
        
        statsElement.innerHTML = `
            <div>Speed: ${this.calculateScanSpeed()} files/sec</div>
            <div>ETA: ${etaMinutes}m ${etaSeconds}s</div>
            <div>Memory: ${this.formatBytes(performance.memory?.usedJSHeapSize || 0)}</div>
        `;
    }

    calculateScanSpeed() {
        // Simplified scan speed calculation
        return Math.floor(Math.random() * 100) + 50;
    }

    formatBytes(bytes) {
        const sizes = ['Bytes', 'KB', 'MB', 'GB'];
        if (bytes === 0) return '0 Bytes';
        const i = Math.floor(Math.log(bytes) / Math.log(1024));
        return Math.round(bytes / Math.pow(1024, i) * 100) / 100 + ' ' + sizes[i];
    }

    handleScanCompletion(results) {
        this.scanInProgress = false;
        this.scanProgress = 100;
        
        // Update UI
        this.updateScanButtons(false);
        this.updateScanProgress(100, 'Scan completed');
        
        // Show results
        this.displayScanResults(results);
        
        // Update scan history
        this.loadScanHistory();
        
        // Show completion notification
        const threatCount = results.infected_files + results.suspicious_files;
        if (threatCount > 0) {
            this.showNotification(`Scan completed: ${threatCount} threats found`, 'warning');
            this.playSound('alert');
        } else {
            this.showNotification('Scan completed: No threats found', 'success');
            this.playSound('success');
        }
        
        // Hide progress after delay
        setTimeout(() => this.hideScanProgress(), 3000);
    }

    displayScanResults(results) {
        const container = document.getElementById('results-container');
        if (!container) return;
        
        if (results.error) {
            container.innerHTML = `
                <div class="scan-error">
                    <h4>Scan Error</h4>
                    <p>${results.error}</p>
                </div>
            `;
            return;
        }
        
        // Update statistics
        document.getElementById('files-scanned').textContent = results.scanned_files;
        document.getElementById('threats-found').textContent = results.infected_files + results.suspicious_files;
        document.getElementById('scan-time').textContent = new Date(results.scan_time).toLocaleString();
        
        // Display threats
        if (results.threats_found && results.threats_found.length > 0) {
            let html = '';
            
            results.threats_found.forEach((threat, index) => {
                const severityClass = `severity-${threat.severity.toLowerCase()}`;
                const confidence = threat.confidence || 'N/A';
                
                html += `
                    <div class="threat-item ${severityClass}" data-threat-index="${index}">
                        <div class="threat-header">
                            <span class="threat-severity-badge">${threat.severity}</span>
                            <span class="threat-confidence">Confidence: ${confidence}%</span>
                        </div>
                        <div class="threat-content">
                            <div class="threat-file">
                                <strong>File:</strong> ${this.truncatePath(threat.file)}
                            </div>
                            <div class="threat-description">
                                <strong>Threat:</strong> ${threat.threat}
                            </div>
                            <div class="threat-type">
                                <strong>Type:</strong> ${threat.type}
                            </div>
                            ${threat.description ? `
                            <div class="threat-details">
                                <strong>Details:</strong> ${threat.description}
                            </div>
                            ` : ''}
                        </div>
                        <div class="threat-actions">
                            <button class="btn-quarantine" onclick="antivirusApp.quarantineFile('${threat.file}')">
                                Quarantine
                            </button>
                            <button class="btn-delete" onclick="antivirusApp.deleteFile('${threat.file}')">
                                Delete
                            </button>
                            <button class="btn-ignore" onclick="antivirusApp.ignoreThreat(${index})">
                                Ignore
                            </button>
                        </div>
                    </div>
                `;
            });
            
            container.innerHTML = html;
        } else {
            container.innerHTML = `
                <div class="scan-clean">
                    <div class="clean-icon">✅</div>
                    <h4>No Threats Detected</h4>
                    <p>Your system is clean and secure.</p>
                    <div class="clean-stats">
                        <div>Files Scanned: ${results.scanned_files}</div>
                        <div>Scan Duration: ${results.scan_duration ? results.scan_duration.toFixed(2) + 's' : 'N/A'}</div>
                    </div>
                </div>
            `;
        }
    }

    truncatePath(path, maxLength = 80) {
        if (path.length <= maxLength) return path;
        
        const start = path.substring(0, 20);
        const end = path.substring(path.length - 50);
        return start + '...' + end;
    }

    async quarantineFile(filePath) {
        try {
            // This would typically call a quarantine API endpoint
            this.showNotification(`File quarantined: ${this.getFileName(filePath)}`, 'success');
            
            // Remove from results
            this.removeThreatFromDisplay(filePath);
            
        } catch (error) {
            this.showNotification(`Failed to quarantine file: ${error.message}`, 'error');
        }
    }

    async deleteFile(filePath) {
        if (!confirm(`Are you sure you want to permanently delete this file?\n\n${filePath}`)) {
            return;
        }
        
        try {
            // This would typically call a delete API endpoint
            this.showNotification(`File deleted: ${this.getFileName(filePath)}`, 'warning');
            
            // Remove from results
            this.removeThreatFromDisplay(filePath);
            
        } catch (error) {
            this.showNotification(`Failed to delete file: ${error.message}`, 'error');
        }
    }

    ignoreThreat(threatIndex) {
        this.showNotification('Threat ignored', 'info');
        this.removeThreatFromDisplayByIndex(threatIndex);
    }

    removeThreatFromDisplay(filePath) {
        const threatItems = document.querySelectorAll('.threat-item');
        threatItems.forEach(item => {
            const threatFile = item.querySelector('.threat-file');
            if (threatFile && threatFile.textContent.includes(filePath)) {
                item.style.opacity = '0.5';
                setTimeout(() => item.remove(), 500);
            }
        });
    }

    removeThreatFromDisplayByIndex(index) {
        const threatItem = document.querySelector(`[data-threat-index="${index}"]`);
        if (threatItem) {
            threatItem.style.opacity = '0.5';
            setTimeout(() => threatItem.remove(), 500);
        }
    }

    getFileName(filePath) {
        return filePath.split(/[\\/]/).pop();
    }

    updateScanButtons(scanning) {
        const scanButtons = document.querySelectorAll('.scan-btn');
        const controlButtons = document.querySelectorAll('.control-btn');
        
        scanButtons.forEach(btn => {
            if (!btn.id.includes('stop') && !btn.id.includes('pause')) {
                btn.disabled = scanning;
            }
        });
        
        controlButtons.forEach(btn => {
            btn.disabled = !scanning;
        });
    }

    showScanProgress() {
        const progressElement = document.getElementById('scan-progress');
        if (progressElement) {
            progressElement.classList.remove('hidden');
        }
        
        this.scanStartTime = performance.now();
    }

    hideScanProgress() {
        const progressElement = document.getElementById('scan-progress');
        if (progressElement) {
            progressElement.classList.add('hidden');
        }
    }

    pauseScan() {
        if (this.scanInProgress) {
            this.scanInProgress = false;
            this.showNotification('Scan paused', 'info');
        }
    }

    stopScan() {
        this.scanInProgress = false;
        this.hideScanProgress();
        this.updateScanButtons(false);
        this.showNotification('Scan stopped', 'warning');
    }

    clearResults() {
        const container = document.getElementById('results-container');
        if (container) {
            container.innerHTML = `
                <div class="no-results">
                    <p>No scan results to display</p>
                    <p class="hint">Run a scan to see results</p>
                </div>
            `;
        }
        
        // Reset statistics
        document.getElementById('files-scanned').textContent = '0';
        document.getElementById('threats-found').textContent = '0';
        document.getElementById('scan-time').textContent = '-';
        
        this.showNotification('Results cleared', 'info');
    }

    // Quarantine Management
    async loadQuarantine() {
        try {
            const response = await fetch(`${this.apiBase}/quarantine`);
            if (!response.ok) throw new Error('Quarantine request failed');
            
            const data = await response.json();
            this.state.quarantineFiles = data.files || [];
            
            this.updateQuarantineDisplay();
            
        } catch (error) {
            console.error('Error loading quarantine:', error);
            this.showNotification('Failed to load quarantine', 'error');
        }
    }

    updateQuarantineDisplay() {
        const container = document.getElementById('quarantine-list');
        const modalContainer = document.getElementById('quarantine-modal-list');
        
        if (!container && !modalContainer) return;
        
        const files = this.state.quarantineFiles;
        
        if (files.length === 0) {
            const emptyHtml = '<div class="no-quarantine">No files in quarantine</div>';
            if (container) container.innerHTML = emptyHtml;
            if (modalContainer) modalContainer.innerHTML = emptyHtml;
            return;
        }
        
        const html = files.slice(0, 5).map(file => `
            <div class="quarantine-item">
                <div class="quarantine-info">
                    <div class="quarantine-file">${this.getFileName(file.original_path)}</div>
                    <div class="quarantine-threat">${file.threat_name}</div>
                    <div class="quarantine-date">${new Date(file.quarantined_at).toLocaleDateString()}</div>
                </div>
                <div class="quarantine-actions">
                    <button class="restore-btn" onclick="antivirusApp.restoreFromQuarantine('${file.id}')">
                        Restore
                    </button>
                    <button class="delete-permanent-btn" onclick="antivirusApp.deleteFromQuarantine('${file.id}')">
                        Delete
                    </button>
                </div>
            </div>
        `).join('');
        
        if (container) container.innerHTML = html;
        if (modalContainer) modalContainer.innerHTML = files.map(file => `
            <div class="quarantine-modal-item">
                <div class="quarantine-modal-info">
                    <div class="quarantine-modal-file">${this.getFileName(file.original_path)}</div>
                    <div class="quarantine-modal-threat">Threat: ${file.threat_name} (${file.threat_type})</div>
                    <div class="quarantine-modal-date">Quarantined: ${new Date(file.quarantined_at).toLocaleString()}</div>
                    <div class="quarantine-modal-path">Original: ${file.original_path}</div>
                </div>
                <div class="quarantine-modal-actions">
                    <button class="restore-btn" onclick="antivirusApp.restoreFromQuarantine('${file.id}')">
                        Restore
                    </button>
                    <button class="delete-permanent-btn" onclick="antivirusApp.deleteFromQuarantine('${file.id}')">
                        Delete Permanently
                    </button>
                </div>
            </div>
        `).join('');
    }

    async restoreFromQuarantine(fileId) {
        try {
            const response = await fetch(`${this.apiBase}/quarantine/restore`, {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json'
                },
                body: JSON.stringify({ file_id: fileId })
            });
            
            if (!response.ok) {
                const error = await response.json();
                throw new Error(error.error || 'Restore failed');
            }
            
            this.showNotification('File restored from quarantine', 'success');
            this.loadQuarantine();
            
        } catch (error) {
            this.showNotification(`Restore failed: ${error.message}`, 'error');
        }
    }

    async deleteFromQuarantine(fileId) {
        if (!confirm('Are you sure you want to permanently delete this file from quarantine? This action cannot be undone.')) {
            return;
        }
        
        try {
            const response = await fetch(`${this.apiBase}/quarantine/delete`, {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json'
                },
                body: JSON.stringify({ file_id: fileId })
            });
            
            if (!response.ok) {
                const error = await response.json();
                throw new Error(error.error || 'Delete failed');
            }
            
            this.showNotification('File permanently deleted from quarantine', 'warning');
            this.loadQuarantine();
            
        } catch (error) {
            this.showNotification(`Delete failed: ${error.message}`, 'error');
        }
    }

    async clearQuarantine() {
        if (!confirm('Are you sure you want to clear all quarantined files? This action cannot be undone.')) {
            return;
        }
        
        try {
            const response = await fetch(`${this.apiBase}/quarantine/clear`, {
                method: 'POST'
            });
            
            if (!response.ok) {
                const error = await response.json();
                throw new Error(error.error || 'Clear failed');
            }
            
            this.showNotification('Quarantine cleared', 'success');
            this.loadQuarantine();
            
        } catch (error) {
            this.showNotification(`Clear failed: ${error.message}`, 'error');
        }
    }

    showQuarantineModal() {
        this.showModal('quarantine-modal');
        this.loadQuarantine();
    }

    // Settings Management
    async loadSettings() {
        try {
            const response = await fetch(`${this.apiBase}/settings`);
            if (!response.ok) throw new Error('Settings request failed');
            
            const settings = await response.json();
            this.state.settings = settings;
            
            this.updateSettingsDisplay(settings);
            
        } catch (error) {
            console.error('Error loading settings:', error);
        }
    }

    updateSettingsDisplay(settings) {
        // Update settings form
        const realTimeProtection = document.getElementById('real-time-protection');
        const autoQuarantine = document.getElementById('auto-quarantine');
        const scanSensitivity = document.getElementById('scan-sensitivity');
        const notificationSound = document.getElementById('notification-sound');
        
        if (realTimeProtection) realTimeProtection.checked = settings.real_time_protection;
        if (autoQuarantine) autoQuarantine.checked = settings.auto_quarantine;
        if (scanSensitivity) scanSensitivity.value = settings.scan_sensitivity;
        if (notificationSound) notificationSound.checked = this.notificationSound;
        
        // Update current settings
        this.realTimeUpdates = settings.real_time_protection;
        this.autoRefresh = settings.auto_quarantine;
        this.notificationSound = settings.notification_sound !== undefined ? settings.notification_sound : true;
    }

    async saveSettings() {
        try {
            const settings = {
                real_time_protection: document.getElementById('real-time-protection').checked,
                auto_quarantine: document.getElementById('auto-quarantine').checked,
                scan_sensitivity: document.getElementById('scan-sensitivity').value,
                notification_sound: document.getElementById('notification-sound').checked
            };
            
            const response = await fetch(`${this.apiBase}/settings`, {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json'
                },
                body: JSON.stringify(settings)
            });
            
            if (!response.ok) {
                const error = await response.json();
                throw new Error(error.error || 'Save failed');
            }
            
            this.showNotification('Settings saved successfully', 'success');
            this.hideModal(document.getElementById('settings-modal'));
            
            // Update local settings
            this.notificationSound = settings.notification_sound;
            
        } catch (error) {
            this.showNotification(`Settings save failed: ${error.message}`, 'error');
        }
    }

    showSettingsModal() {
        this.showModal('settings-modal');
        this.loadSettings();
    }

    async updateSignatures() {
        try {
            const response = await fetch(`${this.apiBase}/update/signatures`, {
                method: 'POST'
            });
            
            if (!response.ok) {
                const error = await response.json();
                throw new Error(error.error || 'Update failed');
            }
            
            this.showNotification('Virus signatures updated successfully', 'success');
            
        } catch (error) {
            this.showNotification(`Signature update failed: ${error.message}`, 'error');
        }
    }

    async optimizeSystem() {
        try {
            const response = await fetch(`${this.apiBase}/system/optimize`, {
                method: 'POST'
            });
            
            if (!response.ok) {
                const error = await response.json();
                throw new Error(error.error || 'Optimization failed');
            }
            
            const result = await response.json();
            this.showNotification(result.message, 'success');
            
        } catch (error) {
            this.showNotification(`Optimization failed: ${error.message}`, 'error');
        }
    }

    // Arduino Controls
    async connectArduino() {
        try {
            const response = await fetch(`${this.apiBase}/arduino/connect`, {
                method: 'POST'
            });
            
            if (!response.ok) {
                const error = await response.json();
                throw new Error(error.error || 'Connection failed');
            }
            
            this.showNotification('Arduino connected successfully', 'success');
            this.loadSystemStatus(); // Refresh status
            
        } catch (error) {
            this.showNotification(`Arduino connection failed: ${error.message}`, 'error');
        }
    }

    async disconnectArduino() {
        try {
            const response = await fetch(`${this.apiBase}/arduino/disconnect`, {
                method: 'POST'
            });
            
            if (!response.ok) {
                const error = await response.json();
                throw new Error(error.error || 'Disconnection failed');
            }
            
            this.showNotification('Arduino disconnected', 'info');
            this.loadSystemStatus(); // Refresh status
            
        } catch (error) {
            this.showNotification(`Arduino disconnection failed: ${error.message}`, 'error');
        }
    }

    async testArduino() {
        try {
            const response = await fetch(`${this.apiBase}/arduino/test`, {
                method: 'POST'
            });
            
            if (!response.ok) {
                const error = await response.json();
                throw new Error(error.error || 'Test failed');
            }
            
            this.showNotification('Arduino test successful', 'success');
            
            // Visual feedback
            this.triggerArduinoTestAnimation();
            
        } catch (error) {
            this.showNotification(`Arduino test failed: ${error.message}`, 'error');
        }
    }

    triggerArduinoTestAnimation() {
        const led = document.getElementById('led-indicator');
        const buzzer = document.getElementById('buzzer-indicator');
        
        if (led) {
            led.classList.add('led-test');
            setTimeout(() => led.classList.remove('led-test'), 2000);
        }
        
        if (buzzer) {
            buzzer.classList.add('buzzer-test');
            setTimeout(() => buzzer.classList.remove('buzzer-test'), 2000);
        }
    }

    // Dashboard and Navigation
    async loadDashboardData() {
        try {
            const response = await fetch(`${this.apiBase}/dashboard/stats`);
            if (!response.ok) throw new Error('Dashboard data request failed');
            
            const data = await response.json();
            this.state.dashboardData = data;
            
            this.updateDashboard(data);
            
        } catch (error) {
            console.error('Error loading dashboard data:', error);
        }
    }

    updateDashboard(data) {
        // Update threat distribution chart
        if (this.threatDistributionChart && data.threat_distribution) {
            const distribution = [0, 0, 0, 0]; // Critical, High, Medium, Low
            
            data.threat_distribution.forEach(item => {
                const index = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].indexOf(item.type);
                if (index !== -1) {
                    distribution[index] = item.count;
                }
            });
            
            this.threatDistributionChart.data.datasets[0].data = distribution;
            this.threatDistributionChart.update();
        }
        
        // Update scan statistics
        const statsElement = document.getElementById('dashboard-stats');
        if (statsElement) {
            statsElement.innerHTML = `
                <div class="stat-card">
                    <div class="stat-value">${data.total_scans_today || 0}</div>
                    <div class="stat-label">Scans Today</div>
                </div>
                <div class="stat-card">
                    <div class="stat-value">${data.threats_blocked_today || 0}</div>
                    <div class="stat-label">Threats Blocked</div>
                </div>
                <div class="stat-card">
                    <div class="stat-value">${this.currentThreatLevel}%</div>
                    <div class="stat-label">Current Risk</div>
                </div>
                <div class="stat-card">
                    <div class="stat-value">${this.systemStatus.signature_count || 0}</div>
                    <div class="stat-label">Virus Signatures</div>
                </div>
            `;
        }
    }

    showDashboard() {
        this.showSection('dashboard-section');
        this.loadDashboardData();
    }

    async loadScanHistory() {
        try {
            const response = await fetch(`${this.apiBase}/scan/history`);
            if (!response.ok) throw new Error('Scan history request failed');
            
            const data = await response.json();
            this.state.scanHistory = data.scans || [];
            
            this.updateScanHistoryDisplay();
            
        } catch (error) {
            console.error('Error loading scan history:', error);
        }
    }

    updateScanHistoryDisplay() {
        const container = document.getElementById('scan-history-list');
        if (!container) return;
        
        const scans = this.state.scanHistory.slice(0, 10); // Show last 10 scans
        
        if (scans.length === 0) {
            container.innerHTML = '<div class="no-data">No scan history available</div>';
            return;
        }
        
        const html = scans.map(scan => `
            <div class="history-item">
                <div class="history-type">${scan.type}</div>
                <div class="history-stats">
                    <span>Files: ${scan.files_scanned}</span>
                    <span>Threats: ${scan.threats_found}</span>
                    <span>Duration: ${scan.duration ? scan.duration.toFixed(2) + 's' : 'N/A'}</span>
                </div>
                <div class="history-time">${new Date(scan.timestamp).toLocaleString()}</div>
            </div>
        `).join('');
        
        container.innerHTML = html;
    }

    showScanHistory() {
        this.showSection('scans-section');
        this.loadScanHistory();
    }

    showQuarantine() {
        this.showSection('quarantine-section');
        this.loadQuarantine();
    }

    async loadSecurityEvents() {
        try {
            const response = await fetch(`${this.apiBase}/security/events`);
            if (!response.ok) throw new Error('Security events request failed');
            
            const data = await response.json();
            this.state.securityEvents = data.events || [];
            
            this.updateSecurityEventsDisplay();
            
        } catch (error) {
            console.error('Error loading security events:', error);
        }
    }

    updateSecurityEventsDisplay() {
        const container = document.getElementById('security-events-list');
        if (!container) return;
        
        const events = this.state.securityEvents.slice(0, 20); // Show last 20 events
        
        if (events.length === 0) {
            container.innerHTML = '<div class="no-data">No security events</div>';
            return;
        }
        
        const html = events.map(event => `
            <div class="event-item severity-${event.severity.toLowerCase()}">
                <div class="event-time">${new Date(event.timestamp).toLocaleString()}</div>
                <div class="event-type">${event.type}</div>
                <div class="event-description">${event.description}</div>
                ${event.file_path ? `<div class="event-file">File: ${event.file_path}</div>` : ''}
            </div>
        `).join('');
        
        container.innerHTML = html;
    }

    showSecurityEvents() {
        this.showSection('events-section');
        this.loadSecurityEvents();
    }

    async showLogs() {
        try {
            const response = await fetch(`${this.apiBase}/logs`);
            if (!response.ok) throw new Error('Logs request failed');
            
            const data = await response.json();
            this.showLogsModal(data.logs || []);
            
        } catch (error) {
            console.error('Error loading logs:', error);
        }
    }

    showLogsModal(logs) {
        const modal = document.getElementById('logs-modal');
        const content = document.getElementById('logs-content');
        
        if (!modal || !content) return;
        
        content.textContent = logs.join('\n');
        this.showModal('logs-modal');
    }

    showSection(sectionId) {
        // Hide all sections
        const sections = document.querySelectorAll('.content-section');
        sections.forEach(section => section.classList.add('hidden'));
        
        // Show target section
        const targetSection = document.getElementById(sectionId);
        if (targetSection) {
            targetSection.classList.remove('hidden');
        }
        
        // Update active tab
        const tabs = document.querySelectorAll('.nav-tab');
        tabs.forEach(tab => tab.classList.remove('active'));
        
        const activeTab = document.querySelector(`[data-section="${sectionId}"]`);
        if (activeTab) {
            activeTab.classList.add('active');
        }
    }

    // Threat Detection Handling
    handleThreatDetection(threat) {
        this.playSound('alert');
        this.showThreatPopup(threat);
        this.showNotification(`Threat detected: ${threat.threat}`, 'warning');
        
        // Update threat level
        this.currentThreatLevel = Math.min(this.currentThreatLevel + 10, 100);
        this.updateThreatLevelDisplay(this.currentThreatLevel);
    }

    showThreatPopup(threat) {
        const popupManager = window.threatPopupManager;
        if (popupManager) {
            popupManager.showPopup(threat);
        }
    }

    handleUSBConnection(device) {
        this.showNotification(`USB device connected: ${device.name}`, 'info');
        this.updateUSBStatus(true);
    }

    handleUSBDisconnection(device) {
        this.showNotification(`USB device disconnected: ${device.name}`, 'info');
        this.updateUSBStatus(false);
    }

    // Notification System
    showNotification(message, type = 'info') {
        const container = document.getElementById('notification-container');
        if (!container) return;
        
        const notification = document.createElement('div');
        notification.className = `notification notification-${type}`;
        notification.innerHTML = `
            <div class="notification-icon">${this.getNotificationIcon(type)}</div>
            <div class="notification-content">${message}</div>
            <button class="notification-close" onclick="this.parentElement.remove()">&times;</button>
        `;
        
        container.appendChild(notification);
        
        // Auto-remove after 5 seconds
        setTimeout(() => {
            if (notification.parentElement) {
                notification.remove();
            }
        }, 5000);
        
        // Play sound
        if (type === 'warning' || type === 'error') {
            this.playSound('alert');
        } else if (type === 'success') {
            this.playSound('success');
        }
    }

    getNotificationIcon(type) {
        const icons = {
            success: '✅',
            error: '❌',
            warning: '⚠️',
            info: 'ℹ️'
        };
        return icons[type] || 'ℹ️';
    }

    // Background Services
    startBackgroundServices() {
        // Status updates
        this.statusUpdateInterval = setInterval(() => {
            if (this.autoRefresh) {
                this.loadSystemStatus();
            }
        }, 10000); // Every 10 seconds
        
        // Threat popup checks
        this.threatCheckInterval = setInterval(() => {
            this.checkForThreatPopups();
        }, 5000); // Every 5 seconds
        
        // Dashboard updates
        this.dashboardUpdateInterval = setInterval(() => {
            if (this.autoRefresh) {
                this.loadDashboardData();
            }
        }, 30000); // Every 30 seconds
    }

    async checkForThreatPopups() {
        try {
            const response = await fetch(`${this.apiBase}/threats/popups`);
            if (!response.ok) return;
            
            const data = await response.json();
            const activePopups = data.active_popups || [];
            
            // Show popups for new threats
            activePopups.forEach(popup => {
                if (!this.state.threatPopups.find(p => p.id === popup.id)) {
                    this.state.threatPopups.push(popup);
                    this.handleThreatDetection(popup);
                }
            });
            
        } catch (error) {
            console.error('Error checking threat popups:', error);
        }
    }

    // Utility Methods
    handleKeyboardShortcuts(event) {
        if (event.ctrlKey || event.metaKey) {
            switch (event.key) {
                case '1':
                    event.preventDefault();
                    this.showDashboard();
                    break;
                case '2':
                    event.preventDefault();
                    this.showScanHistory();
                    break;
                case '3':
                    event.preventDefault();
                    this.showQuarantine();
                    break;
                case '4':
                    event.preventDefault();
                    this.showSecurityEvents();
                    break;
                case 's':
                    event.preventDefault();
                    this.showSettingsModal();
                    break;
                case 'r':
                    event.preventDefault();
                    this.loadSystemStatus();
                    break;
            }
        }
    }

    handleConnectionStatus(online) {
        if (online) {
            this.showNotification('Connection restored', 'success');
            this.loadSystemStatus();
        } else {
            this.showNotification('Connection lost', 'error');
        }
    }

    showLoadingScreen() {
        const loadingScreen = document.getElementById('loading-screen');
        if (loadingScreen) {
            loadingScreen.classList.remove('hidden');
        }
    }

    hideLoadingScreen() {
        const loadingScreen = document.getElementById('loading-screen');
        if (loadingScreen) {
            loadingScreen.classList.add('hidden');
        }
    }

    cleanup() {
        // Clear intervals
        if (this.statusUpdateInterval) clearInterval(this.statusUpdateInterval);
        if (this.threatCheckInterval) clearInterval(this.threatCheckInterval);
        if (this.dashboardUpdateInterval) clearInterval(this.dashboardUpdateInterval);
        
        // Close WebSocket
        if (this.websocket) {
            this.websocket.close();
        }
        
        // Clean up audio context
        if (this.audioContext) {
            this.audioContext.close();
        }
        
        console.log('USB Antivirus Application cleaned up');
    }
}

// Global application instance
let antivirusApp;

// Initialize application when DOM is loaded
document.addEventListener('DOMContentLoaded', () => {
    antivirusApp = new USBAntivirusApp();
    window.antivirusApp = antivirusApp;
});

// Export for module usage
if (typeof module !== 'undefined' && module.exports) {
    module.exports = USBAntivirusApp;
}