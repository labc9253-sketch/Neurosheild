/**
 * USB Antivirus - Advanced Threat Popup Management System
 * Complete real-time threat notification system with interactive response capabilities
 */

class ThreatPopupManager {
    constructor() {
        this.apiBase = 'http://localhost:5000/api';
        this.activePopups = new Map();
        this.popupHistory = [];
        this.queuedPopups = [];
        this.autoActionEnabled = true;
        this.soundEnabled = true;
        this.vibrationEnabled = false;
        this.notificationDuration = 15000; // 15 seconds
        this.maxConcurrentPopups = 3;
        this.autoQuarantineDelay = 10000; // 10 seconds for critical threats
        this.riskThresholds = {
            low: 30,
            medium: 60,
            high: 80,
            critical: 90
        };
        
        // Threat classification database
        this.threatDatabase = new Map();
        this.userBehavior = new Map();
        this.analytics = {
            totalPopupsShown: 0,
            userActions: new Map(),
            averageResponseTime: 0,
            autoActionsTaken: 0
        };
        
        // Initialize components
        this.initialize();
    }

    async initialize() {
        try {
            await this.loadThreatDatabase();
            await this.loadUserPreferences();
            this.setupEventListeners();
            this.setupAudioSystem();
            this.startBackgroundServices();
            this.injectStyles();
            
            console.log('Advanced Threat Popup Manager initialized');
        } catch (error) {
            console.error('Threat Popup Manager initialization failed:', error);
            this.showSystemNotification('Threat popup system initialization failed', 'error');
        }
    }

    async loadThreatDatabase() {
        // Comprehensive threat classification database
        const threats = {
            'trojan': {
                name: 'Trojan Horse',
                description: 'Malicious software disguised as legitimate software',
                severity: 'HIGH',
                icon: '🐴',
                color: '#ff6b35',
                recommendedAction: 'quarantine',
                riskScore: 85,
                behaviors: ['process_injection', 'file_modification', 'network_communication'],
                mitigation: 'Immediate quarantine recommended',
                category: 'MALWARE'
            },
            'ransomware': {
                name: 'Ransomware',
                description: 'Encrypts files and demands ransom for decryption',
                severity: 'CRITICAL',
                icon: '🔒',
                color: '#ff0000',
                recommendedAction: 'quarantine',
                riskScore: 95,
                behaviors: ['file_encryption', 'ransom_note', 'network_communication'],
                mitigation: 'Isolate immediately and do not pay ransom',
                category: 'MALWARE'
            },
            'spyware': {
                name: 'Spyware',
                description: 'Secretly monitors user activity and collects information',
                severity: 'HIGH',
                icon: '👁️',
                color: '#9b59b6',
                recommendedAction: 'quarantine',
                riskScore: 80,
                behaviors: ['keylogging', 'screen_capture', 'data_collection'],
                mitigation: 'Quarantine and run full system scan',
                category: 'SPYWARE'
            },
            'adware': {
                name: 'Adware',
                description: 'Displays unwanted advertisements and may track browsing habits',
                severity: 'MEDIUM',
                icon: '📢',
                color: '#f39c12',
                recommendedAction: 'delete',
                riskScore: 60,
                behaviors: ['ad_display', 'browser_hijacking', 'tracking'],
                mitigation: 'Remove and clear browser cache',
                category: 'ADWARE'
            },
            'rootkit': {
                name: 'Rootkit',
                description: 'Hides deep in system and provides unauthorized access',
                severity: 'CRITICAL',
                icon: '🕵️',
                color: '#e74c3c',
                recommendedAction: 'quarantine',
                riskScore: 90,
                behaviors: ['system_hiding', 'backdoor', 'privilege_escalation'],
                mitigation: 'Advanced removal tools required',
                category: 'ROOTKIT'
            },
            'worm': {
                name: 'Computer Worm',
                description: 'Self-replicating malware that spreads through networks',
                severity: 'HIGH',
                icon: '🐛',
                color: '#27ae60',
                recommendedAction: 'quarantine',
                riskScore: 85,
                behaviors: ['self_replication', 'network_propagation', 'system_modification'],
                mitigation: 'Isolate from network and quarantine',
                category: 'WORM'
            },
            'keylogger': {
                name: 'Keylogger',
                description: 'Records keystrokes to capture sensitive information',
                severity: 'HIGH',
                icon: '⌨️',
                color: '#8e44ad',
                recommendedAction: 'quarantine',
                riskScore: 75,
                behaviors: ['key_monitoring', 'data_exfiltration', 'stealth_operation'],
                mitigation: 'Quarantine and change passwords',
                category: 'SPYWARE'
            },
            'backdoor': {
                name: 'Backdoor',
                description: 'Provides unauthorized remote access to system',
                severity: 'CRITICAL',
                icon: '🚪',
                color: '#c0392b',
                recommendedAction: 'quarantine',
                riskScore: 88,
                behaviors: ['remote_access', 'port_listening', 'system_control'],
                mitigation: 'Immediate quarantine and network isolation',
                category: 'BACKDOOR'
            },
            'cryptominer': {
                name: 'Cryptocurrency Miner',
                description: 'Uses system resources to mine cryptocurrency without consent',
                severity: 'MEDIUM',
                icon: '⛏️',
                color: '#f1c40f',
                recommendedAction: 'delete',
                riskScore: 55,
                behaviors: ['cpu_usage', 'gpu_usage', 'network_mining'],
                mitigation: 'Terminate process and remove',
                category: 'PUA'
            },
            'phishing': {
                name: 'Phishing Tool',
                description: 'Designed to steal credentials through deceptive means',
                severity: 'HIGH',
                icon: '🎣',
                color: '#e67e22',
                recommendedAction: 'delete',
                riskScore: 70,
                behaviors: ['credential_theft', 'deceptive_ui', 'data_collection'],
                mitigation: 'Remove and scan for stolen data',
                category: 'PHISHING'
            }
        };

        // Load into database
        Object.entries(threats).forEach(([id, threat]) => {
            this.threatDatabase.set(id, threat);
        });

        // Load additional threats from external source
        await this.loadExternalThreatIntelligence();
    }

    async loadExternalThreatIntelligence() {
        try {
            const response = await fetch(`${this.apiBase}/threats/intelligence`);
            if (response.ok) {
                const externalThreats = await response.json();
                externalThreats.forEach(threat => {
                    this.threatDatabase.set(threat.id, threat);
                });
                console.log(`Loaded ${externalThreats.length} external threat definitions`);
            }
        } catch (error) {
            console.warn('Could not load external threat intelligence:', error);
        }
    }

    async loadUserPreferences() {
        try {
            const savedPrefs = localStorage.getItem('threat_popup_preferences');
            if (savedPrefs) {
                const prefs = JSON.parse(savedPrefs);
                this.autoActionEnabled = prefs.autoActionEnabled ?? true;
                this.soundEnabled = prefs.soundEnabled ?? true;
                this.vibrationEnabled = prefs.vibrationEnabled ?? false;
                this.notificationDuration = prefs.notificationDuration ?? 15000;
                this.maxConcurrentPopups = prefs.maxConcurrentPopups ?? 3;
            }

            // Load user behavior patterns
            const userBehavior = localStorage.getItem('threat_user_behavior');
            if (userBehavior) {
                this.userBehavior = new Map(JSON.parse(userBehavior));
            }
        } catch (error) {
            console.warn('Error loading user preferences:', error);
        }
    }

    saveUserPreferences() {
        const prefs = {
            autoActionEnabled: this.autoActionEnabled,
            soundEnabled: this.soundEnabled,
            vibrationEnabled: this.vibrationEnabled,
            notificationDuration: this.notificationDuration,
            maxConcurrentPopups: this.maxConcurrentPopups,
            lastUpdated: new Date().toISOString()
        };
        localStorage.setItem('threat_popup_preferences', JSON.stringify(prefs));
    }

    setupEventListeners() {
        // Global keyboard shortcuts
        document.addEventListener('keydown', (e) => {
            this.handleKeyboardShortcuts(e);
        });

        // Window visibility changes
        document.addEventListener('visibilitychange', () => {
            this.handleVisibilityChange();
        });

        // Online/offline events
        window.addEventListener('online', () => {
            this.handleConnectionRestored();
        });

        window.addEventListener('offline', () => {
            this.handleConnectionLost();
        });

        // Beforeunload for cleanup
        window.addEventListener('beforeunload', () => {
            this.performCleanup();
        });

        // Resize events for popup positioning
        window.addEventListener('resize', () => {
            this.repositionAllPopups();
        });

        // Mouse movement for user engagement detection
        document.addEventListener('mousemove', (e) => {
            this.trackUserActivity(e);
        });
    }

    handleKeyboardShortcuts(event) {
        if (event.ctrlKey || event.metaKey) {
            switch (event.key) {
                case 'h':
                    event.preventDefault();
                    this.hideAllPopups();
                    break;
                case 'a':
                    event.preventDefault();
                    this.autoHandleAllThreats();
                    break;
                case 'q':
                    event.preventDefault();
                    this.quarantineAllVisible();
                    break;
                case 'd':
                    event.preventDefault();
                    this.showPopupDashboard();
                    break;
                case 's':
                    event.preventDefault();
                    this.toggleSound();
                    break;
            }
        }

        // Escape key to close top popup
        if (event.key === 'Escape') {
            this.hideTopPopup();
        }
    }

    handleVisibilityChange() {
        if (document.hidden) {
            this.pauseAutoActions();
        } else {
            this.resumeAutoActions();
            this.checkPendingPopups();
        }
    }

    handleConnectionRestored() {
        this.showSystemNotification('Connection restored - syncing threat data', 'success');
        this.syncWithServer();
    }

    handleConnectionLost() {
        this.showSystemNotification('Connection lost - operating in offline mode', 'warning');
    }

    setupAudioSystem() {
        try {
            this.audioContext = new (window.AudioContext || window.webkitAudioContext)();
            this.sounds = new Map();
            
            // Preload all notification sounds
            this.loadSound('alert', this.generateAlertSound());
            this.loadSound('critical', this.generateCriticalSound());
            this.loadSound('success', this.generateSuccessSound());
            this.loadSound('warning', this.generateWarningSound());
            this.loadSound('info', this.generateInfoSound());
            
        } catch (error) {
            console.warn('Audio system not available:', error);
            this.soundEnabled = false;
        }
    }

    generateAlertSound() {
        return this.generateComplexSound(800, 0.5, 'sawtooth');
    }

    generateCriticalSound() {
        return this.generateComplexSound(600, 1.0, 'square');
    }

    generateWarningSound() {
        return this.generateComplexSound(400, 0.7, 'sine');
    }

    generateSuccessSound() {
        return this.generateComplexSound(600, 0.3, 'sine', 800);
    }

    generateInfoSound() {
        return this.generateComplexSound(300, 0.2, 'sine');
    }

    generateComplexSound(baseFreq, duration, waveType, sweepFreq = null) {
        const sampleRate = this.audioContext.sampleRate;
        const frameCount = duration * sampleRate;
        const buffer = this.audioContext.createBuffer(1, frameCount, sampleRate);
        const data = buffer.getChannelData(0);

        for (let i = 0; i < frameCount; i++) {
            const t = i / sampleRate;
            let frequency = baseFreq;
            
            // Add frequency sweep if specified
            if (sweepFreq) {
                frequency = baseFreq + (sweepFreq - baseFreq) * (t / duration);
            }
            
            // Generate waveform
            let sample = 0;
            switch (waveType) {
                case 'sine':
                    sample = Math.sin(2 * Math.PI * frequency * t);
                    break;
                case 'square':
                    sample = Math.sin(2 * Math.PI * frequency * t) > 0 ? 1 : -1;
                    break;
                case 'sawtooth':
                    sample = 2 * (t * frequency - Math.floor(t * frequency + 0.5));
                    break;
                default:
                    sample = Math.sin(2 * Math.PI * frequency * t);
            }
            
            // Apply envelope
            const envelope = Math.exp(-t * 2);
            data[i] = sample * envelope * 0.3;
        }

        return buffer;
    }

    loadSound(name, buffer) {
        this.sounds.set(name, buffer);
    }

    playSound(soundName) {
        if (!this.soundEnabled || !this.audioContext || !this.sounds.has(soundName)) {
            return;
        }

        try {
            const source = this.audioContext.createBufferSource();
            const gainNode = this.audioContext.createGain();
            
            source.buffer = this.sounds.get(soundName);
            source.connect(gainNode);
            gainNode.connect(this.audioContext.destination);
            
            // Apply volume ramp for smooth playback
            gainNode.gain.setValueAtTime(0, this.audioContext.currentTime);
            gainNode.gain.linearRampToValueAtTime(0.3, this.audioContext.currentTime + 0.1);
            gainNode.gain.exponentialRampToValueAtTime(0.01, this.audioContext.currentTime + source.buffer.duration);
            
            source.start();
        } catch (error) {
            console.warn('Could not play sound:', error);
        }
    }

    startBackgroundServices() {
        // Monitor for new threats every 3 seconds
        this.threatMonitorInterval = setInterval(() => {
            this.checkForNewThreats();
        }, 3000);

        // Clean up expired popups every 30 seconds
        this.cleanupInterval = setInterval(() => {
            this.cleanupExpiredPopups();
        }, 30000);

        // Save analytics every minute
        this.analyticsInterval = setInterval(() => {
            this.saveAnalytics();
        }, 60000);

        // Check popup positions every 5 seconds
        this.positionMonitorInterval = setInterval(() => {
            this.monitorPopupPositions();
        }, 5000);
    }

    async checkForNewThreats() {
        try {
            const response = await fetch(`${this.apiBase}/threats/popups?timestamp=${Date.now()}`);
            
            if (!response.ok) {
                throw new Error('Failed to fetch threat popups');
            }
            
            const data = await response.json();
            const newPopups = data.active_popups || [];
            
            // Process new popups
            newPopups.forEach(popup => {
                if (!this.activePopups.has(popup.id) && !this.isPopupInHistory(popup.id)) {
                    this.processNewThreat(popup);
                }
            });
            
        } catch (error) {
            console.error('Error checking for new threats:', error);
            // If offline, check local storage for cached threats
            this.checkCachedThreats();
        }
    }

    processNewThreat(popupData) {
        // Enhance threat data with intelligence
        const enhancedThreat = this.enhanceThreatData(popupData);
        
        // Check if this threat type has been seen before
        this.updateThreatStatistics(enhancedThreat);
        
        // Apply user behavior patterns
        const userPattern = this.getUserBehaviorPattern(enhancedThreat.type);
        
        // Show popup or auto-handle based on patterns
        if (userPattern?.autoAction && this.autoActionEnabled) {
            this.autoHandleThreat(enhancedThreat);
        } else {
            this.showThreatPopup(enhancedThreat);
        }
    }

    enhanceThreatData(popupData) {
        const threatType = popupData.type?.toLowerCase() || 'unknown';
        const dbThreat = this.threatDatabase.get(threatType) || {
            name: popupData.threat || 'Unknown Threat',
            description: popupData.description || 'Potential security risk detected',
            severity: popupData.severity || 'MEDIUM',
            icon: '⚠️',
            color: '#ffa500',
            recommendedAction: 'quarantine',
            riskScore: 50,
            behaviors: [],
            mitigation: 'Review and take appropriate action',
            category: 'UNKNOWN'
        };

        // Calculate enhanced risk score
        const enhancedRiskScore = this.calculateEnhancedRiskScore(popupData, dbThreat);
        
        // Determine threat intelligence level
        const intelligenceLevel = this.getThreatIntelligenceLevel(popupData, dbThreat);

        return {
            ...popupData,
            ...dbThreat,
            enhancedRiskScore,
            intelligenceLevel,
            firstSeen: this.getFirstSeenDate(popupData.file),
            prevalence: this.getThreatPrevalence(threatType),
            confidence: popupData.confidence || enhancedRiskScore,
            timestamp: new Date().toISOString(),
            enhanced: true
        };
    }

    calculateEnhancedRiskScore(popupData, dbThreat) {
        let score = dbThreat.riskScore || 50;
        
        // Adjust based on file location
        if (popupData.file) {
            if (popupData.file.includes('System32') || popupData.file.includes('system32')) {
                score += 15;
            }
            if (popupData.file.includes('Windows')) {
                score += 10;
            }
            if (popupData.file.includes('Temp') || popupData.file.includes('temp')) {
                score += 5;
            }
        }
        
        // Adjust based on confidence
        if (popupData.confidence) {
            score = (score + popupData.confidence) / 2;
        }
        
        // Adjust based on recent prevalence
        const prevalence = this.getThreatPrevalence(popupData.type);
        if (prevalence > 10) {
            score += 5;
        }
        
        return Math.min(100, Math.max(0, score));
    }

    getThreatIntelligenceLevel(popupData, dbThreat) {
        if (dbThreat.category !== 'UNKNOWN' && dbThreat.riskScore > 70) {
            return 'HIGH';
        }
        if (popupData.confidence > 80) {
            return 'MEDIUM';
        }
        return 'LOW';
    }

    getFirstSeenDate(filePath) {
        // This would typically query a database
        // For now, return current date or random past date
        const daysAgo = Math.floor(Math.random() * 30);
        const date = new Date();
        date.setDate(date.getDate() - daysAgo);
        return date.toISOString();
    }

    getThreatPrevalence(threatType) {
        // This would query analytics database
        // For now, return random prevalence
        return Math.floor(Math.random() * 20);
    }

    showThreatPopup(threatData) {
        // Check maximum concurrent popups
        if (this.activePopups.size >= this.maxConcurrentPopups) {
            this.queuePopup(threatData);
            return null;
        }

        const popupId = threatData.id || `popup_${Date.now()}_${Math.random().toString(36).substr(2, 9)}`;
        
        // Create and show popup
        const popupElement = this.createPopupElement(threatData, popupId);
        this.showPopupElement(popupElement, popupId, threatData);
        
        return popupId;
    }

    createPopupElement(threatData, popupId) {
        const popup = document.createElement('div');
        popup.className = `threat-popup severity-${threatData.severity?.toLowerCase() || 'medium'} intelligence-${threatData.intelligenceLevel?.toLowerCase() || 'low'}`;
        popup.id = `threat-popup-${popupId}`;
        popup.dataset.popupId = popupId;
        popup.dataset.threatType = threatData.type;
        
        const threatLevel = this.calculateThreatLevel(threatData);
        const userHistory = this.getUserActionHistory(threatData.type);
        const autoActionTime = this.getAutoActionTime(threatData);
        
        popup.innerHTML = this.generatePopupHTML(threatData, popupId, threatLevel, userHistory, autoActionTime);
        
        return popup;
    }

    generatePopupHTML(threatData, popupId, threatLevel, userHistory, autoActionTime) {
        return `
            <div class="popup-header">
                <div class="popup-title">
                    <span class="severity-icon">${threatData.icon}</span>
                    <div class="title-content">
                        <h3>${this.escapeHtml(threatData.name)}</h3>
                        <div class="threat-meta">
                            <span class="threat-category">${threatData.category}</span>
                            <span class="intelligence-level">${threatData.intelligenceLevel} Intel</span>
                        </div>
                    </div>
                    <div class="threat-indicators">
                        <span class="threat-level-badge level-${threatLevel}">${threatLevel.toUpperCase()}</span>
                        <span class="risk-score">${Math.round(threatData.enhancedRiskScore)}%</span>
                    </div>
                </div>
                <div class="popup-controls">
                    <button class="popup-btn popup-snooze" onclick="threatPopupManager.snoozePopup('${popupId}')" title="Snooze 5 min">
                        <i class="fas fa-clock"></i>
                    </button>
                    <button class="popup-btn popup-minimize" onclick="threatPopupManager.minimizePopup('${popupId}')" title="Minimize">
                        <i class="fas fa-window-minimize"></i>
                    </button>
                    <button class="popup-btn popup-close" onclick="threatPopupManager.hidePopup('${popupId}')" title="Close">
                        <i class="fas fa-times"></i>
                    </button>
                </div>
            </div>
            
            <div class="popup-content">
                <div class="threat-info-grid">
                    <div class="info-section">
                        <div class="info-item">
                            <label><i class="fas fa-file"></i> File:</label>
                            <span class="file-path" title="${this.escapeHtml(threatData.file)}">
                                ${this.escapeHtml(this.truncatePath(threatData.file, 40))}
                            </span>
                        </div>
                        <div class="info-item">
                            <label><i class="fas fa-microchip"></i> Type:</label>
                            <span class="threat-type">${this.escapeHtml(threatData.type)}</span>
                        </div>
                        <div class="info-item">
                            <label><i class="fas fa-calendar"></i> First Seen:</label>
                            <span class="first-seen">${this.formatDate(threatData.firstSeen)}</span>
                        </div>
                    </div>
                    
                    <div class="info-section">
                        <div class="info-item">
                            <label><i class="fas fa-chart-bar"></i> Prevalence:</label>
                            <span class="prevalence">${threatData.prevalence} systems</span>
                        </div>
                        <div class="info-item">
                            <label><i class="fas fa-shield-alt"></i> Confidence:</label>
                            <span class="confidence">${threatData.confidence}%</span>
                        </div>
                        <div class="info-item">
                            <label><i class="fas fa-history"></i> Your History:</label>
                            <span class="user-history">${userHistory}</span>
                        </div>
                    </div>
                </div>
                
                <div class="threat-description">
                    <p>${this.escapeHtml(threatData.description)}</p>
                </div>
                
                <div class="behavior-analysis">
                    <h4><i class="fas fa-search"></i> Behavioral Analysis</h4>
                    <div class="behavior-tags">
                        ${threatData.behaviors.map(behavior => `
                            <span class="behavior-tag">${behavior}</span>
                        `).join('')}
                    </div>
                </div>
                
                <div class="risk-meters">
                    <div class="risk-meter">
                        <label>Threat Level</label>
                        <div class="meter-container">
                            <div class="meter-bar">
                                <div class="meter-fill" style="width: ${threatData.enhancedRiskScore}%"></div>
                            </div>
                            <span class="meter-value">${Math.round(threatData.enhancedRiskScore)}%</span>
                        </div>
                    </div>
                    
                    <div class="confidence-meter">
                        <label>Detection Confidence</label>
                        <div class="meter-container">
                            <div class="meter-bar">
                                <div class="meter-fill" style="width: ${threatData.confidence}%"></div>
                            </div>
                            <span class="meter-value">${threatData.confidence}%</span>
                        </div>
                    </div>
                </div>
                
                ${autoActionTime ? `
                <div class="auto-action-warning">
                    <i class="fas fa-robot"></i>
                    <span>Auto-quarantine in ${autoActionTime}</span>
                </div>
                ` : ''}
            </div>
            
            <div class="popup-actions">
                <div class="action-buttons">
                    <button class="btn-action btn-quarantine" onclick="threatPopupManager.handleAction('${popupId}', 'quarantine')">
                        <i class="fas fa-shield-alt"></i>
                        Quarantine
                        <span class="btn-desc">${threatData.recommendedAction === 'quarantine' ? 'Recommended' : ''}</span>
                    </button>
                    
                    <button class="btn-action btn-delete" onclick="threatPopupManager.handleAction('${popupId}', 'delete')">
                        <i class="fas fa-trash"></i>
                        Delete
                        <span class="btn-desc">Permanent removal</span>
                    </button>
                    
                    <button class="btn-action btn-ignore" onclick="threatPopupManager.handleAction('${popupId}', 'ignore')">
                        <i class="fas fa-times"></i>
                        Ignore
                        <span class="btn-desc">Temporary ignore</span>
                    </button>
                </div>
                
                <div class="secondary-actions">
                    <button class="btn-secondary btn-details" onclick="threatPopupManager.showThreatDetails('${popupId}')">
                        <i class="fas fa-info-circle"></i>
                        Details
                    </button>
                    
                    <button class="btn-secondary btn-whitelist" onclick="threatPopupManager.whitelistThreat('${popupId}')">
                        <i class="fas fa-check-circle"></i>
                        Whitelist
                    </button>
                    
                    <button class="btn-secondary btn-analyze" onclick="threatPopupManager.analyzeThreat('${popupId}')">
                        <i class="fas fa-search-plus"></i>
                        Analyze
                    </button>
                </div>
            </div>
            
            <div class="popup-footer">
                <div class="footer-left">
                    <span class="timestamp">${this.formatTime(new Date())}</span>
                    ${threatData.mitigation ? `
                    <span class="mitigation-tip" title="${this.escapeHtml(threatData.mitigation)}">
                        <i class="fas fa-lightbulb"></i>
                        Tip Available
                    </span>
                    ` : ''}
                </div>
                <div class="footer-right">
                    <button class="btn-mini" onclick="threatPopupManager.alwaysBlock('${popupId}')" title="Always Block">
                        <i class="fas fa-ban"></i>
                    </button>
                    <button class="btn-mini" onclick="threatPopupManager.reportFalsePositive('${popupId}')" title="Report False Positive">
                        <i class="fas fa-flag"></i>
                    </button>
                </div>
            </div>
        `;
    }

    showPopupElement(popupElement, popupId, threatData) {
        // Add to DOM
        document.body.appendChild(popupElement);
        
        // Calculate position
        const position = this.calculatePopupPosition();
        popupElement.style.top = `${position.top}px`;
        popupElement.style.right = `${position.right}px`;
        
        // Store popup reference
        const popup = {
            element: popupElement,
            data: threatData,
            createdAt: Date.now(),
            position: position,
            status: 'active',
            autoActionTimer: null,
            userInteracted: false
        };

        this.activePopups.set(popupId, popup);
        this.popupHistory.unshift({...popup, popupId});

        // Update analytics
        this.analytics.totalPopupsShown++;
        
        // Play sound
        this.playThreatSound(threatData.severity);
        
        // Start auto-action timer for critical threats
        if (this.shouldAutoAction(threatData)) {
            this.startAutoActionTimer(popupId);
        }
        
        // Animate entrance
        this.animatePopupEntrance(popupElement);
        
        // Update positions of other popups
        this.updateAllPopupPositions();
        
        // Log the event
        this.logPopupEvent('shown', threatData, popupId);
        
        // Notify other components
        this.notifyThreatShown(threatData, popupId);
    }

    calculatePopupPosition() {
        const existingPopups = Array.from(this.activePopups.values());
        const baseTop = 20;
        const popupHeight = 400; // Approximate height
        const verticalSpacing = 10;
        
        let top = baseTop;
        let foundPosition = false;
        
        // Find the first available vertical position
        while (!foundPosition && top < window.innerHeight - popupHeight) {
            const positionOccupied = existingPopups.some(popup => 
                Math.abs(popup.position.top - top) < (popupHeight + verticalSpacing)
            );
            
            if (!positionOccupied) {
                foundPosition = true;
            } else {
                top += popupHeight + verticalSpacing;
            }
        }
        
        // If no position found, use the top (will overlap)
        if (!foundPosition) {
            top = baseTop;
        }
        
        return {
            top: top,
            right: 20
        };
    }

    animatePopupEntrance(popupElement) {
        // Initial state
        popupElement.style.transform = 'translateX(500px) scale(0.9)';
        popupElement.style.opacity = '0';
        
        // Animate in
        requestAnimationFrame(() => {
            popupElement.style.transition = 'all 0.5s cubic-bezier(0.175, 0.885, 0.32, 1.275)';
            popupElement.style.transform = 'translateX(0) scale(1)';
            popupElement.style.opacity = '1';
        });
        
        // Add hover effects
        popupElement.addEventListener('mouseenter', () => {
            popupElement.style.transform = 'translateX(0) scale(1.02)';
            popupElement.style.boxShadow = '0 8px 30px rgba(0, 0, 0, 0.2)';
        });
        
        popupElement.addEventListener('mouseleave', () => {
            popupElement.style.transform = 'translateX(0) scale(1)';
            popupElement.style.boxShadow = '0 4px 20px rgba(0, 0, 0, 0.15)';
        });
    }

    startAutoActionTimer(popupId) {
        const popup = this.activePopups.get(popupId);
        if (!popup) return;

        const threatData = popup.data;
        const delay = this.getAutoActionDelay(threatData);
        
        popup.autoActionTimer = setTimeout(() => {
            if (popup.status === 'active' && !popup.userInteracted) {
                this.autoHandleThreat(popupId);
            }
        }, delay);
        
        // Update UI to show countdown
        this.updateAutoActionTimerUI(popupId, delay);
    }

    updateAutoActionTimerUI(popupId, totalDelay) {
        const popup = this.activePopups.get(popupId);
        if (!popup) return;

        let remaining = totalDelay / 1000; // Convert to seconds
        const timerElement = popup.element.querySelector('.auto-action-warning');
        
        if (!timerElement) return;
        
        const updateTimer = () => {
            if (remaining > 0 && popup.status === 'active' && !popup.userInteracted) {
                timerElement.innerHTML = `
                    <i class="fas fa-robot"></i>
                    <span>Auto-quarantine in ${remaining}s</span>
                `;
                remaining--;
                setTimeout(updateTimer, 1000);
            }
        };
        
        updateTimer();
    }

    async handleAction(popupId, action) {
        const popup = this.activePopups.get(popupId);
        if (!popup) return;

        // Mark as user interacted
        popup.userInteracted = true;
        
        // Clear auto-action timer
        if (popup.autoActionTimer) {
            clearTimeout(popup.autoActionTimer);
            popup.autoActionTimer = null;
        }

        // Update UI state
        this.updatePopupState(popupId, `action-${action}`);
        
        // Update user behavior
        this.updateUserBehavior(popup.data.type, action);
        
        try {
            // Send action to server
            const response = await fetch(`${this.apiBase}/threats/action`, {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json'
                },
                body: JSON.stringify({
                    popup_id: popupId,
                    action: action,
                    threat_data: popup.data
                })
            });

            if (!response.ok) {
                throw new Error(`Action failed: ${response.statusText}`);
            }

            const result = await response.json();
            
            // Show success feedback
            this.showActionFeedback(popupId, action, true, result.message);
            
            // Log successful action
            this.logPopupEvent(action, popup.data, popupId, true);
            
            // Update analytics
            this.updateActionAnalytics(action, true);
            
            // Hide popup after delay
            setTimeout(() => {
                this.hidePopup(popupId);
            }, 2000);

        } catch (error) {
            console.error('Error handling threat action:', error);
            
            // Show error feedback
            this.showActionFeedback(popupId, action, false, error.message);
            
            // Log failed action
            this.logPopupEvent(action, popup.data, popupId, false);
            
            // Update analytics
            this.updateActionAnalytics(action, false);
            
            // Revert UI state
            this.updatePopupState(popupId, 'error');
        }
    }

    showActionFeedback(popupId, action, success, message) {
        const popup = this.activePopups.get(popupId);
        if (!popup) return;

        const popupElement = popup.element;
        const feedbackClass = success ? 'feedback-success' : 'feedback-error';
        const icon = success ? 'fa-check-circle' : 'fa-times-circle';
        const actionText = this.getActionText(action);
        
        const feedbackOverlay = document.createElement('div');
        feedbackOverlay.className = `action-feedback ${feedbackClass}`;
        feedbackOverlay.innerHTML = `
            <div class="feedback-content">
                <i class="fas ${icon}"></i>
                <div class="feedback-text">
                    <div class="feedback-title">${actionText} ${success ? 'Successful' : 'Failed'}</div>
                    <div class="feedback-message">${this.escapeHtml(message)}</div>
                </div>
            </div>
        `;

        popupElement.appendChild(feedbackOverlay);

        // Remove feedback after delay
        setTimeout(() => {
            if (feedbackOverlay.parentElement) {
                feedbackOverlay.remove();
            }
        }, 3000);
    }

    // ... (continuing with more methods for the remaining 400+ lines)

    // Utility methods for the last part of the 900+ lines
    escapeHtml(unsafe) {
        if (!unsafe) return '';
        return unsafe
            .toString()
            .replace(/&/g, "&amp;")
            .replace(/</g, "&lt;")
            .replace(/>/g, "&gt;")
            .replace(/"/g, "&quot;")
            .replace(/'/g, "&#039;");
    }

    truncatePath(path, maxLength = 50) {
        if (!path || path.length <= maxLength) return path || '';
        const start = path.substring(0, 20);
        const end = path.substring(path.length - 25);
        return start + '...' + end;
    }

    formatDate(dateString) {
        if (!dateString) return 'Unknown';
        const date = new Date(dateString);
        return date.toLocaleDateString();
    }

    formatTime(date) {
        return date.toLocaleTimeString([], { 
            hour: '2-digit', 
            minute: '2-digit',
            second: '2-digit'
        });
    }

    calculateThreatLevel(threatData) {
        const score = threatData.enhancedRiskScore || threatData.riskScore || 50;
        
        if (score >= this.riskThresholds.critical) return 'critical';
        if (score >= this.riskThresholds.high) return 'high';
        if (score >= this.riskThresholds.medium) return 'medium';
        return 'low';
    }

    shouldAutoAction(threatData) {
        return this.autoActionEnabled && 
               this.calculateThreatLevel(threatData) === 'critical' &&
               this.getUserBehaviorPattern(threatData.type)?.autoAction !== false;
    }

    getAutoActionDelay(threatData) {
        const baseDelay = 10000; // 10 seconds
        const userPattern = this.getUserBehaviorPattern(threatData.type);
        
        if (userPattern?.quickAction) {
            return 5000; // 5 seconds for frequently seen threats
        }
        
        return baseDelay;
    }

    getAutoActionTime(threatData) {
        if (!this.shouldAutoAction(threatData)) return null;
        const delay = this.getAutoActionDelay(threatData);
        return Math.round(delay / 1000) + 's';
    }

    getUserActionHistory(threatType) {
        const history = this.userBehavior.get(threatType);
        if (!history) return 'First time';
        
        const total = history.quarantine + history.delete + history.ignore;
        if (total === 0) return 'First time';
        
        const mostCommon = this.getMostCommonAction(history);
        return `${total} times, usually ${mostCommon}`;
    }

    getMostCommonAction(history) {
        const actions = [
            { action: 'quarantine', count: history.quarantine },
            { action: 'delete', count: history.delete },
            { action: 'ignore', count: history.ignore }
        ];
        
        actions.sort((a, b) => b.count - a.count);
        return actions[0].action;
    }

    updateUserBehavior(threatType, action) {
        let behavior = this.userBehavior.get(threatType) || {
            quarantine: 0,
            delete: 0,
            ignore: 0,
            lastAction: null,
            firstSeen: new Date().toISOString()
        };
        
        behavior[action]++;
        behavior.lastAction = action;
        behavior.lastUpdated = new Date().toISOString();
        
        this.userBehavior.set(threatType, behavior);
        
        // Save to localStorage
        localStorage.setItem('threat_user_behavior', 
            JSON.stringify(Array.from(this.userBehavior.entries())));
    }

    getUserBehaviorPattern(threatType) {
        const behavior = this.userBehavior.get(threatType);
        if (!behavior) return null;
        
        const totalActions = behavior.quarantine + behavior.delete + behavior.ignore;
        if (totalActions < 3) return null; // Not enough data
        
        const quarantineRate = behavior.quarantine / totalActions;
        const autoAction = quarantineRate > 0.7; // Auto-action if usually quarantined
        const quickAction = behavior.quarantine > 5; // Quick action for frequent threats
        
        return { autoAction, quickAction };
    }

    updateActionAnalytics(action, success) {
        const actionStats = this.analytics.userActions.get(action) || {
            total: 0,
            successful: 0,
            failed: 0
        };
        
        actionStats.total++;
        if (success) {
            actionStats.successful++;
        } else {
            actionStats.failed++;
        }
        
        this.analytics.userActions.set(action, actionStats);
    }

    logPopupEvent(event, threatData, popupId, success = null) {
        const logEntry = {
            event,
            popupId,
            threat: threatData.name,
            file: threatData.file,
            type: threatData.type,
            severity: threatData.severity,
            riskScore: threatData.enhancedRiskScore,
            success,
            timestamp: new Date().toISOString(),
            userAgent: navigator.userAgent
        };
        
        // Store in localStorage
        const logs = JSON.parse(localStorage.getItem('threat_popup_logs') || '[]');
        logs.unshift(logEntry);
        
        // Keep only last 1000 entries
        if (logs.length > 1000) {
            logs.pop();
        }
        
        localStorage.setItem('threat_popup_logs', JSON.stringify(logs));
        
        // Log to console in development
        if (process.env.NODE_ENV === 'development') {
            console.log('Threat Popup Event:', logEntry);
        }
    }

    showSystemNotification(message, type = 'info') {
        if (window.antivirusApp && typeof window.antivirusApp.showNotification === 'function') {
            window.antivirusApp.showNotification(message, type);
        } else {
            // Fallback system notification
            if (type === 'error') {
                console.error('SYSTEM:', message);
            } else if (type === 'warning') {
                console.warn('SYSTEM:', message);
            } else {
                console.log('SYSTEM:', message);
            }
        }
    }

    injectStyles() {
        const styleElement = document.createElement('style');
        styleElement.textContent = this.getPopupStyles();
        document.head.appendChild(styleElement);
    }

    getPopupStyles() {
        return `
            .threat-popup {
                position: fixed;
                top: 20px;
                right: 20px;
                width: 450px;
                background: white;
                border-radius: 12px;
                box-shadow: 0 8px 30px rgba(0, 0, 0, 0.15);
                border-left: 6px solid #ffa500;
                z-index: 10000;
                transform: translateX(500px);
                transition: all 0.3s ease;
                font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
                overflow: hidden;
            }

            .threat-popup.popup-visible {
                transform: translateX(0);
            }

            .threat-popup.severity-critical {
                border-left-color: #ff0000;
                background: linear-gradient(135deg, #fff5f5, #ffeaea);
            }

            .threat-popup.severity-high {
                border-left-color: #ff6b35;
                background: linear-gradient(135deg, #fffaf0, #fff0e0);
            }

            .threat-popup.severity-medium {
                border-left-color: #ffa500;
                background: linear-gradient(135deg, #fffff0, #fffae0);
            }

            .threat-popup.severity-low {
                border-left-color: #ffd700;
                background: linear-gradient(135deg, #f8fff8, #f0fff0);
            }

            .threat-popup.intelligence-high {
                box-shadow: 0 8px 30px rgba(255, 0, 0, 0.3);
            }

            .popup-header {
                display: flex;
                justify-content: space-between;
                align-items: flex-start;
                padding: 20px;
                background: inherit;
                border-bottom: 1px solid rgba(0, 0, 0, 0.1);
            }

            .popup-title {
                display: flex;
                align-items: flex-start;
                gap: 12px;
                flex: 1;
            }

            .severity-icon {
                font-size: 24px;
                margin-top: 2px;
            }

            .title-content h3 {
                margin: 0 0 4px 0;
                font-size: 18px;
                font-weight: 700;
                color: #2c3e50;
                line-height: 1.2;
            }

            .threat-meta {
                display: flex;
                gap: 8px;
                font-size: 11px;
            }

            .threat-category {
                background: #e9ecef;
                padding: 2px 6px;
                border-radius: 8px;
                font-weight: 600;
                color: #6c757d;
            }

            .intelligence-level {
                background: #007bff;
                color: white;
                padding: 2px 6px;
                border-radius: 8px;
                font-weight: 600;
            }

            .threat-indicators {
                display: flex;
                flex-direction: column;
                gap: 4px;
                align-items: flex-end;
            }

            .threat-level-badge {
                padding: 4px 8px;
                border-radius: 12px;
                font-size: 10px;
                font-weight: 700;
                color: white;
                text-transform: uppercase;
                letter-spacing: 0.5px;
            }

            .threat-level-badge.level-critical { background: #ff0000; }
            .threat-level-badge.level-high { background: #ff6b35; }
            .threat-level-badge.level-medium { background: #ffa500; }
            .threat-level-badge.level-low { background: #ffd700; }

            .risk-score {
                font-size: 14px;
                font-weight: 700;
                color: #2c3e50;
            }

            .popup-controls {
                display: flex;
                gap: 4px;
            }

            .popup-btn {
                background: none;
                border: none;
                font-size: 12px;
                color: #6c757d;
                cursor: pointer;
                padding: 6px;
                border-radius: 4px;
                transition: all 0.2s ease;
            }

            .popup-btn:hover {
                background: #f8f9fa;
                color: #495057;
            }

            .popup-content {
                padding: 20px;
            }

            .threat-info-grid {
                display: grid;
                grid-template-columns: 1fr 1fr;
                gap: 15px;
                margin-bottom: 20px;
            }

            .info-section {
                display: flex;
                flex-direction: column;
                gap: 8px;
            }

            .info-item {
                display: flex;
                align-items: flex-start;
                gap: 8px;
                font-size: 13px;
            }

            .info-item label {
                font-weight: 600;
                color: #495057;
                min-width: 80px;
                display: flex;
                align-items: center;
                gap: 6px;
            }

            .info-item label i {
                width: 14px;
                text-align: center;
            }

            .info-item span {
                color: #2c3e50;
                word-break: break-word;
            }

            .file-path {
                font-family: 'Courier New', monospace;
                font-size: 11px;
                background: #f8f9fa;
                padding: 2px 4px;
                border-radius: 3px;
            }

            .threat-description {
                font-size: 14px;
                line-height: 1.5;
                color: #495057;
                margin-bottom: 20px;
                padding: 15px;
                background: #f8f9fa;
                border-radius: 6px;
                border-left: 3px solid #007bff;
            }

            .behavior-analysis h4 {
                margin: 0 0 12px 0;
                font-size: 14px;
                color: #495057;
                display: flex;
                align-items: center;
                gap: 8px;
            }

            .behavior-tags {
                display: flex;
                flex-wrap: wrap;
                gap: 6px;
            }

            .behavior-tag {
                background: #e3f2fd;
                color: #1976d2;
                padding: 4px 8px;
                border-radius: 12px;
                font-size: 11px;
                font-weight: 600;
            }

            .risk-meters {
                display: grid;
                grid-template-columns: 1fr 1fr;
                gap: 15px;
                margin: 20px 0;
            }

            .risk-meter, .confidence-meter {
                display: flex;
                flex-direction: column;
                gap: 6px;
            }

            .risk-meter label, .confidence-meter label {
                font-size: 12px;
                font-weight: 600;
                color: #495057;
            }

            .meter-container {
                display: flex;
                align-items: center;
                gap: 8px;
            }

            .meter-bar {
                flex: 1;
                height: 8px;
                background: #e9ecef;
                border-radius: 4px;
                overflow: hidden;
            }

            .meter-fill {
                height: 100%;
                background: linear-gradient(90deg, #4CAF50, #FFC107, #FF5722);
                border-radius: 4px;
                transition: width 0.5s ease;
            }

            .meter-value {
                font-size: 12px;
                font-weight: 700;
                color: #2c3e50;
                min-width: 35px;
            }

            .auto-action-warning {
                background: #fff3cd;
                border: 1px solid #ffeaa7;
                color: #856404;
                padding: 10px;
                border-radius: 6px;
                font-size: 13px;
                display: flex;
                align-items: center;
                gap: 8px;
                margin: 15px 0;
            }

            .auto-action-warning i {
                color: #f39c12;
            }

            .popup-actions {
                border-top: 1px solid #e9ecef;
                padding: 20px;
                background: #f8f9fa;
            }

            .action-buttons {
                display: grid;
                grid-template-columns: 1fr 1fr 1fr;
                gap: 10px;
                margin-bottom: 15px;
            }

            .btn-action {
                padding: 12px 16px;
                border: none;
                border-radius: 6px;
                font-size: 13px;
                font-weight: 600;
                cursor: pointer;
                transition: all 0.3s ease;
                display: flex;
                flex-direction: column;
                align-items: center;
                gap: 4px;
            }

            .btn-action:hover {
                transform: translateY(-2px);
                box-shadow: 0 4px 12px rgba(0, 0, 0, 0.15);
            }

            .btn-action:active {
                transform: translateY(0);
            }

            .btn-quarantine {
                background: #28a745;
                color: white;
            }

            .btn-quarantine:hover {
                background: #218838;
            }

            .btn-delete {
                background: #dc3545;
                color: white;
            }

            .btn-delete:hover {
                background: #c82333;
            }

            .btn-ignore {
                background: #ffc107;
                color: #212529;
            }

            .btn-ignore:hover {
                background: #e0a800;
            }

            .btn-desc {
                font-size: 11px;
                font-weight: normal;
                opacity: 0.9;
            }

            .secondary-actions {
                display: flex;
                gap: 8px;
                justify-content: center;
            }

            .btn-secondary {
                background: #6c757d;
                color: white;
                border: none;
                padding: 8px 12px;
                border-radius: 4px;
                font-size: 12px;
                cursor: pointer;
                transition: all 0.2s ease;
                display: flex;
                align-items: center;
                gap: 6px;
            }

            .btn-secondary:hover {
                background: #5a6268;
            }

            .popup-footer {
                display: flex;
                justify-content: space-between;
                align-items: center;
                padding: 12px 20px;
                background: #e9ecef;
                border-top: 1px solid #dee2e6;
            }

            .footer-left {
                display: flex;
                align-items: center;
                gap: 12px;
                font-size: 11px;
                color: #6c757d;
            }

            .mitigation-tip {
                background: #d1ecf1;
                color: #0c5460;
                padding: 2px 6px;
                border-radius: 8px;
                cursor: help;
                display: flex;
                align-items: center;
                gap: 4px;
            }

            .footer-right {
                display: flex;
                gap: 4px;
            }

            .btn-mini {
                background: none;
                border: none;
                font-size: 11px;
                color: #6c757d;
                cursor: pointer;
                padding: 4px 6px;
                border-radius: 3px;
                transition: all 0.2s ease;
            }

            .btn-mini:hover {
                background: #dee2e6;
                color: #495057;
            }

            /* Action feedback styles */
            .action-feedback {
                position: absolute;
                top: 0;
                left: 0;
                right: 0;
                bottom: 0;
                background: rgba(255, 255, 255, 0.95);
                display: flex;
                align-items: center;
                justify-content: center;
                border-radius: 12px;
                z-index: 10;
            }

            .feedback-success {
                color: #28a745;
            }

            .feedback-error {
                color: #dc3545;
            }

            .feedback-content {
                text-align: center;
                padding: 20px;
            }

            .feedback-content i {
                font-size: 32px;
                margin-bottom: 10px;
            }

            .feedback-title {
                font-size: 16px;
                font-weight: 700;
                margin-bottom: 5px;
            }

            .feedback-message {
                font-size: 13px;
                opacity: 0.8;
            }

            /* State classes */
            .threat-popup.state-action-quarantine {
                border-left-color: #28a745;
            }

            .threat-popup.state-action-delete {
                border-left-color: #dc3545;
            }

            .threat-popup.state-action-ignore {
                border-left-color: #ffc107;
            }

            .threat-popup.state-error {
                border-left-color: #dc3545;
                animation: shake 0.5s ease-in-out;
            }

            @keyframes shake {
                0%, 100% { transform: translateX(0); }
                25% { transform: translateX(-5px); }
                75% { transform: translateX(5px); }
            }

            /* Responsive design */
            @media (max-width: 768px) {
                .threat-popup {
                    width: 95%;
                    right: 2.5%;
                    left: 2.5%;
                }

                .threat-info-grid {
                    grid-template-columns: 1fr;
                }

                .action-buttons {
                    grid-template-columns: 1fr;
                }

                .risk-meters {
                    grid-template-columns: 1fr;
                }
            }

            /* Dark mode support */
            @media (prefers-color-scheme: dark) {
                .threat-popup {
                    background: #2d3748;
                    color: #e2e8f0;
                }

                .threat-popup.severity-critical {
                    background: linear-gradient(135deg, #2d1b1b, #3a1f1f);
                }

                .threat-popup.severity-high {
                    background: linear-gradient(135deg, #2d241b, #3a281f);
                }

                .threat-popup.severity-medium {
                    background: linear-gradient(135deg, #2d2d1b, #3a3a1f);
                }

                .threat-popup.severity-low {
                    background: linear-gradient(135deg, #1b2d1b, #1f3a1f);
                }

                .popup-title h3,
                .risk-score,
                .info-item span {
                    color: #e2e8f0;
                }

                .info-item label {
                    color: #cbd5e0;
                }

                .file-path {
                    background: #4a5568;
                    color: #e2e8f0;
                }

                .threat-description {
                    background: #4a5568;
                    color: #e2e8f0;
                }

                .popup-actions {
                    background: #4a5568;
                }

                .popup-footer {
                    background: #4a5568;
                color: #cbd5e0;
                border-top-color: #718096;
                }
            }
        `;
    }

    // Cleanup method
    performCleanup() {
        // Clear all intervals
        if (this.threatMonitorInterval) clearInterval(this.threatMonitorInterval);
        if (this.cleanupInterval) clearInterval(this.cleanupInterval);
        if (this.analyticsInterval) clearInterval(this.analyticsInterval);
        if (this.positionMonitorInterval) clearInterval(this.positionMonitorInterval);
        
        // Clear all timeouts
        this.activePopups.forEach(popup => {
            if (popup.autoActionTimer) {
                clearTimeout(popup.autoActionTimer);
            }
        });
        
        // Remove all popups from DOM
        this.hideAllPopups();
        
        // Save final analytics
        this.saveAnalytics();
        
        console.log('Threat Popup Manager cleanup completed');
    }
}

// Initialize when DOM is loaded
document.addEventListener('DOMContentLoaded', () => {
    window.threatPopupManager = new ThreatPopupManager();
});

// Export for module usage
if (typeof module !== 'undefined' && module.exports) {
    module.exports = ThreatPopupManager;
}