/**
 * USB Antivirus - Advanced Settings Management System
 * Comprehensive configuration management with real-time updates and profile handling
 */

class SettingsManager {
    constructor() {
        this.apiBase = 'http://localhost:5000/api';
        this.currentSettings = {};
        this.defaultSettings = {};
        this.userProfiles = new Map();
        this.autoSave = true;
        this.autoSaveDelay = 2000;
        this.saveTimeout = null;
        this.unsavedChanges = false;
        this.settingsHistory = [];
        this.maxHistorySize = 50;
        
        // Initialize settings manager
        this.initialize();
    }

    async initialize() {
        try {
            await this.loadDefaultSettings();
            await this.loadCurrentSettings();
            await this.loadUserProfiles();
            this.setupEventListeners();
            this.setupAutoSave();
            
            console.log('Settings Manager initialized');
        } catch (error) {
            console.error('Settings Manager initialization failed:', error);
        }
    }

    async loadDefaultSettings() {
        this.defaultSettings = {
            // Protection Settings
            real_time_protection: true,
            auto_quarantine: true,
            heuristic_analysis: true,
            behavior_monitoring: true,
            memory_scanning: true,
            boot_sector_protection: true,
            
            // Scan Settings
            scan_sensitivity: 'medium',
            max_file_size: 100,
            scan_archives: true,
            scan_email: false,
            scan_network_drives: false,
            scan_removable_drives: true,
            scan_system_files: true,
            scan_depth: 'deep',
            
            // Performance Settings
            scan_priority: 'normal',
            parallel_scanning: true,
            cache_size: 500,
            max_concurrent_scans: 2,
            cpu_usage_limit: 80,
            memory_usage_limit: 75,
            
            // Notification Settings
            notification_sound: true,
            popup_notifications: true,
            email_notifications: false,
            desktop_notifications: true,
            log_notifications: true,
            critical_only_notifications: false,
            
            // Update Settings
            auto_update_signatures: true,
            update_frequency: 'daily',
            update_channel: 'stable',
            proxy_settings: null,
            update_notifications: true,
            
            // Quarantine Settings
            quarantine_auto_cleanup: true,
            quarantine_retention_days: 30,
            quarantine_max_size: 500,
            backup_before_quarantine: true,
            quarantine_compression: true,
            
            // Exclusion Settings
            excluded_files: [],
            excluded_folders: [],
            excluded_processes: [],
            excluded_extensions: [],
            excluded_urls: [],
            
            // Advanced Settings
            log_level: 'info',
            log_retention_days: 30,
            debug_mode: false,
            developer_mode: false,
            telemetry_enabled: true,
            crash_reporting: true,
            
            // UI Settings
            theme: 'auto',
            language: 'en',
            font_size: 'medium',
            animation_enabled: true,
            compact_mode: false,
            show_technical_details: false
        };
    }

    async loadCurrentSettings() {
        try {
            const response = await fetch(`${this.apiBase}/settings`);
            
            if (response.ok) {
                const settings = await response.json();
                this.currentSettings = { ...this.defaultSettings, ...settings };
            } else {
                this.currentSettings = { ...this.defaultSettings };
            }
            
            this.updateUI();
            
        } catch (error) {
            console.error('Error loading current settings:', error);
            this.currentSettings = { ...this.defaultSettings };
        }
    }

    async loadUserProfiles() {
        try {
            const profiles = JSON.parse(localStorage.getItem('antivirus_profiles') || '{}');
            
            Object.entries(profiles).forEach(([name, settings]) => {
                this.userProfiles.set(name, settings);
            });
            
            // Add default profiles
            if (!this.userProfiles.has('maximum_protection')) {
                this.userProfiles.set('maximum_protection', this.createMaximumProtectionProfile());
            }
            
            if (!this.userProfiles.has('gaming_mode')) {
                this.userProfiles.set('gaming_mode', this.createGamingModeProfile());
            }
            
            if (!this.userProfiles.has('work_mode')) {
                this.userProfiles.set('work_mode', this.createWorkModeProfile());
            }
            
        } catch (error) {
            console.error('Error loading user profiles:', error);
        }
    }

    createMaximumProtectionProfile() {
        return {
            real_time_protection: true,
            auto_quarantine: true,
            heuristic_analysis: true,
            behavior_monitoring: true,
            memory_scanning: true,
            scan_sensitivity: 'aggressive',
            scan_archives: true,
            scan_depth: 'deepest',
            parallel_scanning: true,
            notification_sound: true,
            popup_notifications: true
        };
    }

    createGamingModeProfile() {
        return {
            real_time_protection: false,
            auto_quarantine: true,
            heuristic_analysis: false,
            behavior_monitoring: false,
            memory_scanning: false,
            scan_sensitivity: 'low',
            scan_priority: 'low',
            parallel_scanning: false,
            notification_sound: false,
            popup_notifications: false,
            cpu_usage_limit: 30
        };
    }

    createWorkModeProfile() {
        return {
            real_time_protection: true,
            auto_quarantine: true,
            heuristic_analysis: true,
            behavior_monitoring: true,
            scan_sensitivity: 'medium',
            scan_priority: 'normal',
            parallel_scanning: true,
            notification_sound: false,
            popup_notifications: true,
            desktop_notifications: false,
            email_notifications: true
        };
    }

    setupEventListeners() {
        // Settings form changes
        document.addEventListener('change', (e) => {
            if (e.target.matches('#settings-form input, #settings-form select, #settings-form textarea')) {
                this.handleSettingChange(e.target);
            }
        });

        // Profile selection
        document.addEventListener('change', (e) => {
            if (e.target.id === 'profile-select') {
                this.loadProfile(e.target.value);
            }
        });

        // Import/Export buttons
        document.getElementById('export-settings')?.addEventListener('click', () => this.exportSettings());
        document.getElementById('import-settings')?.addEventListener('click', () => this.importSettings());
        document.getElementById('reset-settings')?.addEventListener('click', () => this.resetSettings());

        // Save profile button
        document.getElementById('save-profile')?.addEventListener('click', () => this.saveCurrentProfile());

        // Keyboard shortcuts
        document.addEventListener('keydown', (e) => {
            if (e.ctrlKey && e.key === 's') {
                e.preventDefault();
                this.saveSettings();
            }
        });

        // Beforeunload event
        window.addEventListener('beforeunload', (e) => {
            if (this.unsavedChanges) {
                e.preventDefault();
                e.returnValue = 'You have unsaved changes. Are you sure you want to leave?';
            }
        });
    }

    setupAutoSave() {
        // Auto-save changes after delay
        setInterval(() => {
            if (this.unsavedChanges) {
                this.saveSettings();
            }
        }, 10000); // Auto-save every 10 seconds
    }

    handleSettingChange(element) {
        const settingName = element.name;
        let value;

        switch (element.type) {
            case 'checkbox':
                value = element.checked;
                break;
            case 'number':
                value = parseFloat(element.value);
                break;
            case 'range':
                value = parseFloat(element.value);
                break;
            default:
                value = element.value;
        }

        this.updateSetting(settingName, value);
        this.unsavedChanges = true;
        
        // Update dependent settings
        this.updateDependentSettings(settingName, value);
        
        // Show save indicator
        this.showSaveIndicator();
        
        // Schedule auto-save
        this.scheduleAutoSave();
    }

    updateSetting(name, value) {
        this.currentSettings[name] = value;
        
        // Add to history
        this.addToHistory(name, value);
        
        // Update UI if needed
        this.updateDependentUI(name, value);
        
        // Apply setting immediately if it's a critical one
        if (this.isCriticalSetting(name)) {
            this.applySettingImmediately(name, value);
        }
    }

    addToHistory(name, value) {
        this.settingsHistory.unshift({
            name: name,
            value: value,
            timestamp: new Date().toISOString(),
            previousValue: this.getPreviousValue(name)
        });

        // Keep history manageable
        if (this.settingsHistory.length > this.maxHistorySize) {
            this.settingsHistory.pop();
        }
    }

    getPreviousValue(name) {
        for (const entry of this.settingsHistory) {
            if (entry.name === name) {
                return entry.value;
            }
        }
        return this.defaultSettings[name];
    }

    updateDependentSettings(changedSetting, newValue) {
        const dependencies = {
            real_time_protection: ['behavior_monitoring', 'memory_scanning'],
            scan_sensitivity: ['heuristic_analysis', 'scan_depth'],
            parallel_scanning: ['max_concurrent_scans'],
            auto_quarantine: ['quarantine_auto_cleanup']
        };

        if (dependencies[changedSetting]) {
            dependencies[changedSetting].forEach(dependentSetting => {
                this.updateDependentSetting(dependentSetting, changedSetting, newValue);
            });
        }
    }

    updateDependentSetting(dependentSetting, changedSetting, newValue) {
        // Implement dependency logic
        switch (dependentSetting) {
            case 'behavior_monitoring':
                if (changedSetting === 'real_time_protection' && !newValue) {
                    this.updateSetting('behavior_monitoring', false);
                    this.updateUIElement('behavior_monitoring', false);
                }
                break;
            case 'max_concurrent_scans':
                if (changedSetting === 'parallel_scanning' && !newValue) {
                    this.updateSetting('max_concurrent_scans', 1);
                    this.updateUIElement('max_concurrent_scans', 1);
                }
                break;
        }
    }

    updateDependentUI(settingName, value) {
        // Show/hide dependent UI elements
        const dependentElements = {
            email_notifications: ['email-settings-group'],
            proxy_settings: ['proxy-settings-group'],
            developer_mode: ['developer-settings-group']
        };

        if (dependentElements[settingName]) {
            dependentElements[settingName].forEach(groupId => {
                const group = document.getElementById(groupId);
                if (group) {
                    group.style.display = value ? 'block' : 'none';
                }
            });
        }
    }

    isCriticalSetting(name) {
        const criticalSettings = [
            'real_time_protection',
            'auto_quarantine',
            'scan_sensitivity',
            'scan_priority'
        ];
        return criticalSettings.includes(name);
    }

    async applySettingImmediately(name, value) {
        try {
            const response = await fetch(`${this.apiBase}/settings/${name}`, {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json'
                },
                body: JSON.stringify({ value: value })
            });

            if (!response.ok) {
                throw new Error('Failed to apply setting');
            }

            console.log(`Setting ${name} applied immediately:`, value);
            
        } catch (error) {
            console.error('Error applying setting immediately:', error);
            // Revert the change in UI
            this.revertSetting(name);
        }
    }

    revertSetting(name) {
        const previousValue = this.getPreviousValue(name);
        this.currentSettings[name] = previousValue;
        this.updateUIElement(name, previousValue);
        this.showNotification(`Failed to apply ${name} setting`, 'error');
    }

    scheduleAutoSave() {
        if (this.saveTimeout) {
            clearTimeout(this.saveTimeout);
        }

        this.saveTimeout = setTimeout(() => {
            if (this.unsavedChanges) {
                this.saveSettings();
            }
        }, this.autoSaveDelay);
    }

    async saveSettings() {
        try {
            const response = await fetch(`${this.apiBase}/settings`, {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json'
                },
                body: JSON.stringify(this.currentSettings)
            });

            if (!response.ok) {
                throw new Error('Failed to save settings');
            }

            this.unsavedChanges = false;
            this.hideSaveIndicator();
            this.showNotification('Settings saved successfully', 'success');
            
            // Update last saved timestamp
            this.updateLastSavedTimestamp();
            
        } catch (error) {
            console.error('Error saving settings:', error);
            this.showNotification('Failed to save settings', 'error');
        }
    }

    async loadProfile(profileName) {
        if (profileName === 'default') {
            this.currentSettings = { ...this.defaultSettings };
        } else if (this.userProfiles.has(profileName)) {
            this.currentSettings = { ...this.defaultSettings, ...this.userProfiles.get(profileName) };
        } else {
            this.showNotification('Profile not found', 'error');
            return;
        }

        this.updateUI();
        this.unsavedChanges = true;
        this.showNotification(`Profile "${profileName}" loaded`, 'success');
    }

    async saveCurrentProfile() {
        const profileName = prompt('Enter profile name:');
        if (!profileName) return;

        if (this.userProfiles.has(profileName)) {
            if (!confirm(`Profile "${profileName}" already exists. Overwrite?`)) {
                return;
            }
        }

        this.userProfiles.set(profileName, { ...this.currentSettings });
        this.saveProfilesToStorage();
        this.updateProfileSelector();
        
        this.showNotification(`Profile "${profileName}" saved`, 'success');
    }

    saveProfilesToStorage() {
        const profilesObj = {};
        this.userProfiles.forEach((settings, name) => {
            profilesObj[name] = settings;
        });
        
        localStorage.setItem('antivirus_profiles', JSON.stringify(profilesObj));
    }

    updateProfileSelector() {
        const selector = document.getElementById('profile-select');
        if (!selector) return;

        // Save current selection
        const currentSelection = selector.value;

        // Clear and repopulate
        selector.innerHTML = `
            <option value="default">Default Settings</option>
            <option value="maximum_protection">Maximum Protection</option>
            <option value="gaming_mode">Gaming Mode</option>
            <option value="work_mode">Work Mode</option>
        `;

        // Add user profiles
        this.userProfiles.forEach((_, name) => {
            if (!['maximum_protection', 'gaming_mode', 'work_mode'].includes(name)) {
                const option = document.createElement('option');
                option.value = name;
                option.textContent = name;
                selector.appendChild(option);
            }
        });

        // Restore selection
        selector.value = currentSelection;
    }

    async resetSettings() {
        if (!confirm('Are you sure you want to reset all settings to default? This action cannot be undone.')) {
            return;
        }

        this.currentSettings = { ...this.defaultSettings };
        this.updateUI();
        this.unsavedChanges = true;
        this.showNotification('Settings reset to default', 'info');
    }

    async exportSettings() {
        const exportData = {
            version: '1.0',
            export_date: new Date().toISOString(),
            settings: this.currentSettings,
            profiles: Object.fromEntries(this.userProfiles)
        };

        const blob = new Blob([JSON.stringify(exportData, null, 2)], { 
            type: 'application/json' 
        });
        
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = `antivirus_settings_${new Date().toISOString().split('T')[0]}.json`;
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        URL.revokeObjectURL(url);
        
        this.showNotification('Settings exported successfully', 'success');
    }

    async importSettings() {
        const input = document.createElement('input');
        input.type = 'file';
        input.accept = '.json';
        
        input.onchange = (e) => {
            const file = e.target.files[0];
            if (!file) return;

            const reader = new FileReader();
            reader.onload = (event) => {
                try {
                    const importData = JSON.parse(event.target.result);
                    
                    if (!this.validateImportData(importData)) {
                        throw new Error('Invalid settings file format');
                    }

                    this.processImportData(importData);
                    this.showNotification('Settings imported successfully', 'success');
                    
                } catch (error) {
                    console.error('Error importing settings:', error);
                    this.showNotification('Failed to import settings: Invalid file format', 'error');
                }
            };
            
            reader.readAsText(file);
        };
        
        input.click();
    }

    validateImportData(data) {
        return data && 
               data.version && 
               data.settings && 
               typeof data.settings === 'object';
    }

    processImportData(importData) {
        // Import main settings
        this.currentSettings = { ...this.defaultSettings, ...importData.settings };
        
        // Import profiles
        if (importData.profiles && typeof importData.profiles === 'object') {
            Object.entries(importData.profiles).forEach(([name, settings]) => {
                this.userProfiles.set(name, settings);
            });
            this.saveProfilesToStorage();
            this.updateProfileSelector();
        }
        
        this.updateUI();
        this.unsavedChanges = true;
    }

    updateUI() {
        // Update all form elements with current settings
        Object.entries(this.currentSettings).forEach(([name, value]) => {
            this.updateUIElement(name, value);
        });
        
        this.updateAdvancedUI();
    }

    updateUIElement(name, value) {
        const element = document.querySelector(`[name="${name}"]`);
        if (!element) return;

        switch (element.type) {
            case 'checkbox':
                element.checked = value;
                break;
            case 'number':
            case 'range':
                element.value = value;
                // Update any associated display
                const display = document.getElementById(`${name}-display`);
                if (display) {
                    display.textContent = value;
                }
                break;
            case 'select-one':
                element.value = value;
                break;
            default:
                element.value = value;
        }

        // Trigger change event for any dependencies
        element.dispatchEvent(new Event('change', { bubbles: true }));
    }

    updateAdvancedUI() {
        // Update performance indicators
        this.updatePerformanceIndicators();
        
        // Update storage usage
        this.updateStorageUsage();
        
        // Update security status
        this.updateSecurityStatus();
    }

    updatePerformanceIndicators() {
        const indicators = {
            scan_performance: this.calculateScanPerformance(),
            system_impact: this.calculateSystemImpact(),
            protection_level: this.calculateProtectionLevel()
        };

        Object.entries(indicators).forEach(([id, value]) => {
            const element = document.getElementById(id);
            if (element) {
                element.style.width = `${value}%`;
                element.setAttribute('data-value', value);
            }
        });
    }

    calculateScanPerformance() {
        let performance = 50; // Base
        
        if (this.currentSettings.parallel_scanning) performance += 20;
        if (this.currentSettings.scan_priority === 'high') performance += 15;
        if (this.currentSettings.cache_size > 200) performance += 10;
        if (this.currentSettings.scan_depth === 'quick') performance += 5;
        
        return Math.min(100, performance);
    }

    calculateSystemImpact() {
        let impact = 30; // Base
        
        if (this.currentSettings.real_time_protection) impact += 20;
        if (this.currentSettings.behavior_monitoring) impact += 15;
        if (this.currentSettings.memory_scanning) impact += 10;
        if (this.currentSettings.scan_sensitivity === 'aggressive') impact += 15;
        if (this.currentSettings.scan_priority === 'high') impact += 10;
        
        return Math.min(100, impact);
    }

    calculateProtectionLevel() {
        let protection = 40; // Base
        
        if (this.currentSettings.real_time_protection) protection += 15;
        if (this.currentSettings.auto_quarantine) protection += 10;
        if (this.currentSettings.heuristic_analysis) protection += 10;
        if (this.currentSettings.behavior_monitoring) protection += 10;
        if (this.currentSettings.memory_scanning) protection += 5;
        if (this.currentSettings.scan_sensitivity === 'aggressive') protection += 10;
        
        return Math.min(100, protection);
    }

    updateStorageUsage() {
        // Calculate and display storage usage for logs and quarantine
        const logSize = this.getLogSize();
        const quarantineSize = this.getQuarantineSize();
        
        document.getElementById('log-size')?.textContent = this.formatFileSize(logSize);
        document.getElementById('quarantine-size')?.textContent = this.formatFileSize(quarantineSize);
    }

    getLogSize() {
        // This would typically come from the server
        return 45 * 1024 * 1024; // 45MB example
    }

    getQuarantineSize() {
        // This would typically come from the server
        return 120 * 1024 * 1024; // 120MB example
    }

    updateSecurityStatus() {
        const status = this.calculateSecurityStatus();
        const statusElement = document.getElementById('security-status');
        
        if (statusElement) {
            statusElement.className = `security-status ${status.level}`;
            statusElement.innerHTML = `
                <i class="fas ${status.icon}"></i>
                <span>${status.message}</span>
            `;
        }
    }

    calculateSecurityStatus() {
        const protectionLevel = this.calculateProtectionLevel();
        
        if (protectionLevel >= 80) {
            return {
                level: 'excellent',
                icon: 'fa-shield-alt',
                message: 'Excellent Protection'
            };
        } else if (protectionLevel >= 60) {
            return {
                level: 'good',
                icon: 'fa-check-circle',
                message: 'Good Protection'
            };
        } else if (protectionLevel >= 40) {
            return {
                level: 'fair',
                icon: 'fa-exclamation-triangle',
                message: 'Fair Protection'
            };
        } else {
            return {
                level: 'poor',
                icon: 'fa-times-circle',
                message: 'Poor Protection'
            };
        }
    }

    showSaveIndicator() {
        let indicator = document.getElementById('save-indicator');
        
        if (!indicator) {
            indicator = document.createElement('div');
            indicator.id = 'save-indicator';
            indicator.className = 'save-indicator';
            indicator.innerHTML = `
                <i class="fas fa-circle-notch fa-spin"></i>
                <span>Unsaved changes</span>
            `;
            document.body.appendChild(indicator);
        }
        
        indicator.style.display = 'block';
    }

    hideSaveIndicator() {
        const indicator = document.getElementById('save-indicator');
        if (indicator) {
            indicator.style.display = 'none';
        }
    }

    updateLastSavedTimestamp() {
        const timestamp = new Date().toLocaleString();
        const element = document.getElementById('last-saved');
        if (element) {
            element.textContent = `Last saved: ${timestamp}`;
        }
    }

    // Utility Methods
    formatFileSize(bytes) {
        if (!bytes || bytes === 0) return '0 B';
        
        const sizes = ['B', 'KB', 'MB', 'GB'];
        const i = Math.floor(Math.log(bytes) / Math.log(1024));
        return Math.round(bytes / Math.pow(1024, i) * 100) / 100 + ' ' + sizes[i];
    }

    showNotification(message, type = 'info') {
        if (window.antivirusApp && typeof window.antivirusApp.showNotification === 'function') {
            window.antivirusApp.showNotification(message, type);
        } else {
            console.log(`${type.toUpperCase()}: ${message}`);
        }
    }

    // Public API
    getSetting(name) {
        return this.currentSettings[name];
    }

    setSetting(name, value) {
        this.updateSetting(name, value);
        this.updateUIElement(name, value);
    }

    getAllSettings() {
        return { ...this.currentSettings };
    }

    getSettingsHistory() {
        return [...this.settingsHistory];
    }

    getProfiles() {
        return Array.from(this.userProfiles.keys());
    }

    cleanup() {
        if (this.saveTimeout) {
            clearTimeout(this.saveTimeout);
        }
        
        if (this.unsavedChanges) {
            this.saveSettings();
        }
    }
}

// Initialize settings manager when DOM is loaded
document.addEventListener('DOMContentLoaded', () => {
    window.settingsManager = new SettingsManager();
});

// CSS Styles for Settings
const settingsStyles = `
.settings-container {
    max-width: 1200px;
    margin: 0 auto;
    padding: 20px;
}

.settings-header {
    display: flex;
    justify-content: space-between;
    align-items: center;
    margin-bottom: 30px;
    padding-bottom: 15px;
    border-bottom: 2px solid #e0e0e0;
}

.settings-title {
    font-size: 28px;
    font-weight: 700;
    color: #2c3e50;
    margin: 0;
}

.settings-actions {
    display: flex;
    gap: 10px;
    align-items: center;
}

.save-indicator {
    position: fixed;
    top: 20px;
    right: 20px;
    background: #ffa500;
    color: white;
    padding: 10px 15px;
    border-radius: 4px;
    font-size: 14px;
    font-weight: 600;
    z-index: 1000;
    display: none;
    align-items: center;
    gap: 8px;
    box-shadow: 0 2px 10px rgba(0, 0, 0, 0.2);
}

.save-indicator i {
    animation: spin 1s linear infinite;
}

@keyframes spin {
    0% { transform: rotate(0deg); }
    100% { transform: rotate(360deg); }
}

.settings-grid {
    display: grid;
    grid-template-columns: 250px 1fr;
    gap: 30px;
}

.settings-sidebar {
    background: #f8f9fa;
    border-radius: 8px;
    padding: 20px;
    height: fit-content;
    position: sticky;
    top: 20px;
}

.settings-nav {
    list-style: none;
    padding: 0;
    margin: 0;
}

.settings-nav li {
    margin-bottom: 5px;
}

.settings-nav a {
    display: block;
    padding: 12px 15px;
    color: #555;
    text-decoration: none;
    border-radius: 4px;
    transition: all 0.2s ease;
    font-weight: 500;
}

.settings-nav a:hover {
    background: #e9ecef;
    color: #333;
}

.settings-nav a.active {
    background: #007bff;
    color: white;
}

.settings-content {
    background: white;
    border-radius: 8px;
    box-shadow: 0 2px 10px rgba(0, 0, 0, 0.1);
    padding: 30px;
}

.settings-section {
    margin-bottom: 40px;
}

.settings-section:last-child {
    margin-bottom: 0;
}

.settings-section h2 {
    font-size: 22px;
    font-weight: 600;
    color: #2c3e50;
    margin: 0 0 20px 0;
    padding-bottom: 10px;
    border-bottom: 1px solid #e0e0e0;
}

.settings-group {
    margin-bottom: 25px;
}

.settings-group h3 {
    font-size: 16px;
    font-weight: 600;
    color: #34495e;
    margin: 0 0 15px 0;
}

.setting-item {
    display: flex;
    justify-content: space-between;
    align-items: center;
    padding: 15px 0;
    border-bottom: 1px solid #f0f0f0;
}

.setting-item:last-child {
    border-bottom: none;
}

.setting-info {
    flex: 1;
}

.setting-label {
    font-weight: 600;
    color: #2c3e50;
    margin-bottom: 5px;
    display: block;
}

.setting-description {
    font-size: 13px;
    color: #7f8c8d;
    line-height: 1.4;
}

.setting-control {
    min-width: 150px;
    text-align: right;
}

.setting-control input[type="checkbox"] {
    width: 18px;
    height: 18px;
}

.setting-control input[type="range"] {
    width: 120px;
}

.setting-control select {
    min-width: 120px;
    padding: 6px 8px;
    border: 1px solid #ddd;
    border-radius: 4px;
    background: white;
}

.range-value {
    display: inline-block;
    min-width: 40px;
    text-align: center;
    font-weight: 600;
    color: #2c3e50;
}

/* Performance Indicators */
.performance-indicators {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
    gap: 20px;
    margin: 25px 0;
}

.indicator {
    text-align: center;
    padding: 20px;
    background: #f8f9fa;
    border-radius: 8px;
}

.indicator-label {
    font-size: 14px;
    font-weight: 600;
    color: #7f8c8d;
    margin-bottom: 10px;
}

.indicator-bar {
    height: 8px;
    background: #e9ecef;
    border-radius: 4px;
    overflow: hidden;
    margin-bottom: 8px;
}

.indicator-fill {
    height: 100%;
    border-radius: 4px;
    transition: width 0.3s ease;
}

.indicator-fill[data-value]::after {
    content: attr(data-value) '%';
    position: absolute;
    right: -35px;
    top: -2px;
    font-size: 11px;
    font-weight: 600;
    color: #2c3e50;
}

.indicator-value {
    font-size: 12px;
    color: #7f8c8d;
}

/* Security Status */
.security-status {
    padding: 15px;
    border-radius: 6px;
    margin: 20px 0;
    display: flex;
    align-items: center;
    gap: 10px;
    font-weight: 600;
}

.security-status.excellent {
    background: #d4edda;
    color: #155724;
    border: 1px solid #c3e6cb;
}

.security-status.good {
    background: #fff3cd;
    color: #856404;
    border: 1px solid #ffeaa7;
}

.security-status.fair {
    background: #ffeaa7;
    color: #856404;
    border: 1px solid #f39c12;
}

.security-status.poor {
    background: #f8d7da;
    color: #721c24;
    border: 1px solid #f5c6cb;
}

/* Profile Selector */
.profile-selector {
    display: flex;
    gap: 10px;
    align-items: center;
    margin-bottom: 20px;
}

.profile-selector select {
    flex: 1;
    padding: 8px 12px;
    border: 1px solid #ddd;
    border-radius: 4px;
    background: white;
}

/* Storage Usage */
.storage-usage {
    background: #f8f9fa;
    padding: 20px;
    border-radius: 6px;
    margin: 20px 0;
}

.storage-item {
    display: flex;
    justify-content: space-between;
    align-items: center;
    padding: 10px 0;
    border-bottom: 1px solid #e9ecef;
}

.storage-item:last-child {
    border-bottom: none;
}

.storage-label {
    font-weight: 600;
    color: #2c3e50;
}

.storage-size {
    color: #7f8c8d;
    font-weight: 600;
}

/* Responsive Design */
@media (max-width: 768px) {
    .settings-grid {
        grid-template-columns: 1fr;
    }
    
    .settings-sidebar {
        position: static;
        margin-bottom: 20px;
    }
    
    .settings-nav {
        display: flex;
        overflow-x: auto;
        gap: 10px;
    }
    
    .settings-nav li {
        margin-bottom: 0;
    }
    
    .settings-nav a {
        white-space: nowrap;
    }
    
    .setting-item {
        flex-direction: column;
        align-items: flex-start;
        gap: 10px;
    }
    
    .setting-control {
        text-align: left;
        width: 100%;
    }
    
    .performance-indicators {
        grid-template-columns: 1fr;
    }
}

/* Dark Mode Support */
@media (prefers-color-scheme: dark) {
    .settings-content {
        background: #2d3748;
        color: #e2e8f0;
    }
    
    .settings-title {
        color: #e2e8f0;
    }
    
    .settings-section h2 {
        color: #e2e8f0;
        border-bottom-color: #4a5568;
    }
    
    .setting-label {
        color: #e2e8f0;
    }
    
    .setting-description {
        color: #a0aec0;
    }
    
    .settings-sidebar {
        background: #4a5568;
    }
    
    .settings-nav a {
        color: #cbd5e0;
    }
    
    .settings-nav a:hover {
        background: #718096;
        color: #e2e8f0;
    }
    
    .indicator {
        background: #4a5568;
    }
    
    .indicator-label {
        color: #cbd5e0;
    }
    
    .storage-usage {
        background: #4a5568;
    }
    
    .storage-label {
        color: #e2e8f0;
    }
}

/* High Contrast Mode */
@media (prefers-contrast: high) {
    .settings-section h2 {
        border-bottom-width: 2px;
    }
    
    .setting-item {
        border-bottom-width: 2px;
    }
    
    .security-status {
        border-width: 2px;
    }
}
`;

// Inject styles into document
const settingsStyleSheet = document.createElement('style');
settingsStyleSheet.textContent = settingsStyles;
document.head.appendChild(settingsStyleSheet);

// Export for module usage
if (typeof module !== 'undefined' && module.exports) {
    module.exports = SettingsManager;
}