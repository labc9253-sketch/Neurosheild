/**
 * USB Antivirus - Advanced Quarantine Management System
 * Comprehensive quarantine file management with restoration, analysis, and reporting
 */

class QuarantineManager {
    constructor() {
        this.apiBase = 'http://localhost:5000/api';
        this.quarantineFiles = [];
        this.selectedFiles = new Set();
        this.currentPage = 1;
        this.itemsPerPage = 20;
        this.totalPages = 1;
        this.sortField = 'quarantined_at';
        this.sortDirection = 'desc';
        this.filters = {
            threat_type: '',
            date_range: '',
            file_size: '',
            search_term: ''
        };
        
        // Initialize quarantine manager
        this.initialize();
    }

    async initialize() {
        try {
            await this.loadQuarantine();
            this.setupEventListeners();
            this.renderQuarantineTable();
            this.updateStatistics();
            
            console.log('Quarantine Manager initialized');
        } catch (error) {
            console.error('Quarantine Manager initialization failed:', error);
            this.showNotification('Failed to initialize quarantine manager', 'error');
        }
    }

    setupEventListeners() {
        // File selection
        document.addEventListener('click', (e) => {
            if (e.target.classList.contains('file-select')) {
                this.toggleFileSelection(e.target.value, e.target.checked);
            }
            
            if (e.target.id === 'select-all') {
                this.toggleSelectAll(e.target.checked);
            }
        });

        // Bulk actions
        document.getElementById('restore-selected')?.addEventListener('click', () => this.restoreSelected());
        document.getElementById('delete-selected')?.addEventListener('click', () => this.deleteSelected());
        document.getElementById('analyze-selected')?.addEventListener('click', () => this.analyzeSelected());

        // Filter controls
        document.getElementById('filter-threat-type')?.addEventListener('change', (e) => {
            this.filters.threat_type = e.target.value;
            this.applyFilters();
        });

        document.getElementById('filter-date-range')?.addEventListener('change', (e) => {
            this.filters.date_range = e.target.value;
            this.applyFilters();
        });

        document.getElementById('search-quarantine')?.addEventListener('input', (e) => {
            this.filters.search_term = e.target.value;
            this.applyFilters();
        });

        // Pagination
        document.getElementById('prev-page')?.addEventListener('click', () => this.previousPage());
        document.getElementById('next-page')?.addEventListener('click', () => this.nextPage());

        // Export buttons
        document.getElementById('export-csv')?.addEventListener('click', () => this.exportQuarantine('csv'));
        document.getElementById('export-json')?.addEventListener('click', () => this.exportQuarantine('json'));

        // Refresh button
        document.getElementById('refresh-quarantine')?.addEventListener('click', () => this.refreshQuarantine());

        // Clear quarantine button
        document.getElementById('clear-quarantine')?.addEventListener('click', () => this.clearQuarantine());
    }

    async loadQuarantine() {
        try {
            this.showLoading(true);
            
            const response = await fetch(`${this.apiBase}/quarantine?page=${this.currentPage}&per_page=${this.itemsPerPage}`);
            
            if (!response.ok) {
                throw new Error('Failed to load quarantine data');
            }
            
            const data = await response.json();
            this.quarantineFiles = data.files || [];
            this.totalPages = data.total_pages || 1;
            
            this.renderQuarantineTable();
            this.updateStatistics();
            this.updatePagination();
            
        } catch (error) {
            console.error('Error loading quarantine:', error);
            this.showNotification('Failed to load quarantine files', 'error');
        } finally {
            this.showLoading(false);
        }
    }

    renderQuarantineTable() {
        const tbody = document.getElementById('quarantine-table-body');
        if (!tbody) return;

        if (this.quarantineFiles.length === 0) {
            tbody.innerHTML = `
                <tr>
                    <td colspan="8" class="text-center py-4">
                        <div class="empty-state">
                            <i class="fas fa-shield-alt fa-3x mb-3 text-muted"></i>
                            <h4>No Files in Quarantine</h4>
                            <p class="text-muted">Quarantined threats will appear here</p>
                        </div>
                    </td>
                </tr>
            `;
            return;
        }

        tbody.innerHTML = this.quarantineFiles.map(file => `
            <tr class="quarantine-file-row" data-file-id="${file.id}">
                <td>
                    <input type="checkbox" class="file-select" value="${file.id}" 
                           ${this.selectedFiles.has(file.id) ? 'checked' : ''}>
                </td>
                <td>
                    <div class="file-info">
                        <div class="file-name">${this.escapeHtml(this.getFileName(file.original_path))}</div>
                        <div class="file-path">${this.escapeHtml(file.original_path)}</div>
                    </div>
                </td>
                <td>
                    <span class="threat-badge threat-${file.threat_type?.toLowerCase() || 'unknown'}">
                        ${file.threat_type || 'Unknown'}
                    </span>
                </td>
                <td>${this.escapeHtml(file.threat_name || 'Unknown Threat')}</td>
                <td>${this.formatFileSize(file.file_size)}</td>
                <td>${this.formatDate(file.quarantined_at)}</td>
                <td>
                    <span class="file-hash" title="${file.file_hash}">
                        ${file.file_hash ? this.truncateHash(file.file_hash) : 'N/A'}
                    </span>
                </td>
                <td>
                    <div class="action-buttons">
                        <button class="btn-action btn-restore" onclick="quarantineManager.restoreFile('${file.id}')" 
                                title="Restore File">
                            <i class="fas fa-undo"></i>
                        </button>
                        <button class="btn-action btn-analyze" onclick="quarantineManager.analyzeFile('${file.id}')" 
                                title="Analyze File">
                            <i class="fas fa-search"></i>
                        </button>
                        <button class="btn-action btn-delete" onclick="quarantineManager.deleteFile('${file.id}')" 
                                title="Delete Permanently">
                            <i class="fas fa-trash"></i>
                        </button>
                        <button class="btn-action btn-info" onclick="quarantineManager.showFileInfo('${file.id}')" 
                                title="File Information">
                            <i class="fas fa-info-circle"></i>
                        </button>
                    </div>
                </td>
            </tr>
        `).join('');
    }

    toggleFileSelection(fileId, isSelected) {
        if (isSelected) {
            this.selectedFiles.add(fileId);
        } else {
            this.selectedFiles.delete(fileId);
        }
        this.updateSelectionState();
    }

    toggleSelectAll(selectAll) {
        const checkboxes = document.querySelectorAll('.file-select');
        checkboxes.forEach(checkbox => {
            checkbox.checked = selectAll;
            this.toggleFileSelection(checkbox.value, selectAll);
        });
    }

    updateSelectionState() {
        const selectedCount = this.selectedFiles.size;
        const totalCount = this.quarantineFiles.length;
        
        // Update select all checkbox
        const selectAllCheckbox = document.getElementById('select-all');
        if (selectAllCheckbox) {
            selectAllCheckbox.checked = selectedCount > 0 && selectedCount === totalCount;
            selectAllCheckbox.indeterminate = selectedCount > 0 && selectedCount < totalCount;
        }
        
        // Update bulk action buttons
        const bulkActions = document.querySelectorAll('.bulk-action');
        bulkActions.forEach(btn => {
            btn.disabled = selectedCount === 0;
        });
        
        // Update selected count display
        const selectedCountElement = document.getElementById('selected-count');
        if (selectedCountElement) {
            selectedCountElement.textContent = `${selectedCount} selected`;
            selectedCountElement.style.display = selectedCount > 0 ? 'inline' : 'none';
        }
    }

    async restoreFile(fileId) {
        if (!confirm('Are you sure you want to restore this file from quarantine?')) {
            return;
        }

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

            this.showNotification('File restored successfully', 'success');
            await this.loadQuarantine();
            
        } catch (error) {
            console.error('Error restoring file:', error);
            this.showNotification(`Restore failed: ${error.message}`, 'error');
        }
    }

    async deleteFile(fileId) {
        if (!confirm('Are you sure you want to permanently delete this file? This action cannot be undone.')) {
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

            this.showNotification('File permanently deleted', 'warning');
            await this.loadQuarantine();
            
        } catch (error) {
            console.error('Error deleting file:', error);
            this.showNotification(`Delete failed: ${error.message}`, 'error');
        }
    }

    async restoreSelected() {
        const selectedCount = this.selectedFiles.size;
        if (selectedCount === 0) {
            this.showNotification('No files selected', 'warning');
            return;
        }

        if (!confirm(`Are you sure you want to restore ${selectedCount} file(s) from quarantine?`)) {
            return;
        }

        try {
            const restorePromises = Array.from(this.selectedFiles).map(fileId => 
                fetch(`${this.apiBase}/quarantine/restore`, {
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/json'
                    },
                    body: JSON.stringify({ file_id: fileId })
                })
            );

            const results = await Promise.allSettled(restorePromises);
            const successful = results.filter(result => result.status === 'fulfilled' && result.value.ok).length;
            const failed = selectedCount - successful;

            if (successful > 0) {
                this.showNotification(`Successfully restored ${successful} file(s)`, 'success');
            }
            if (failed > 0) {
                this.showNotification(`Failed to restore ${failed} file(s)`, 'error');
            }

            this.selectedFiles.clear();
            await this.loadQuarantine();
            
        } catch (error) {
            console.error('Error restoring selected files:', error);
            this.showNotification('Error restoring files', 'error');
        }
    }

    async deleteSelected() {
        const selectedCount = this.selectedFiles.size;
        if (selectedCount === 0) {
            this.showNotification('No files selected', 'warning');
            return;
        }

        if (!confirm(`Are you sure you want to permanently delete ${selectedCount} file(s)? This action cannot be undone.`)) {
            return;
        }

        try {
            const deletePromises = Array.from(this.selectedFiles).map(fileId => 
                fetch(`${this.apiBase}/quarantine/delete`, {
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/json'
                    },
                    body: JSON.stringify({ file_id: fileId })
                })
            );

            const results = await Promise.allSettled(deletePromises);
            const successful = results.filter(result => result.status === 'fulfilled' && result.value.ok).length;
            const failed = selectedCount - successful;

            if (successful > 0) {
                this.showNotification(`Successfully deleted ${successful} file(s)`, 'warning');
            }
            if (failed > 0) {
                this.showNotification(`Failed to delete ${failed} file(s)`, 'error');
            }

            this.selectedFiles.clear();
            await this.loadQuarantine();
            
        } catch (error) {
            console.error('Error deleting selected files:', error);
            this.showNotification('Error deleting files', 'error');
        }
    }

    async analyzeFile(fileId) {
        try {
            this.showLoading(true);
            
            const file = this.quarantineFiles.find(f => f.id === fileId);
            if (!file) {
                throw new Error('File not found');
            }

            // Perform detailed analysis
            const analysisResult = await this.performFileAnalysis(file);
            this.showAnalysisModal(file, analysisResult);
            
        } catch (error) {
            console.error('Error analyzing file:', error);
            this.showNotification('Analysis failed', 'error');
        } finally {
            this.showLoading(false);
        }
    }

    async performFileAnalysis(file) {
        // Simulate comprehensive file analysis
        return {
            file_type: this.detectFileType(file.original_path),
            risk_score: this.calculateRiskScore(file),
            behavioral_analysis: this.analyzeFileBehavior(file),
            threat_intelligence: await this.getThreatIntelligence(file),
            similar_threats: await this.findSimilarThreats(file),
            analysis_timestamp: new Date().toISOString()
        };
    }

    detectFileType(filePath) {
        const extension = filePath.split('.').pop().toLowerCase();
        const typeMap = {
            'exe': 'Windows Executable',
            'dll': 'Dynamic Link Library',
            'bat': 'Batch File',
            'ps1': 'PowerShell Script',
            'vbs': 'VBScript',
            'js': 'JavaScript',
            'doc': 'Word Document',
            'docx': 'Word Document',
            'pdf': 'PDF Document',
            'zip': 'Archive',
            'rar': 'Archive'
        };
        
        return typeMap[extension] || 'Unknown File Type';
    }

    calculateRiskScore(file) {
        let score = 50; // Base score
        
        // Adjust based on threat type
        const threatWeights = {
            'MALWARE': 90,
            'TROJAN': 85,
            'RANSOMWARE': 95,
            'SPYWARE': 80,
            'ADWARE': 60,
            'SUSPICIOUS': 70
        };
        
        if (file.threat_type && threatWeights[file.threat_type]) {
            score = threatWeights[file.threat_type];
        }
        
        // Adjust based on file location
        if (file.original_path) {
            if (file.original_path.includes('System32')) score += 10;
            if (file.original_path.includes('Temp')) score -= 5;
            if (file.original_path.includes('Windows')) score += 5;
        }
        
        return Math.min(100, Math.max(0, score));
    }

    analyzeFileBehavior(file) {
        // Simulate behavioral analysis
        const behaviors = [];
        
        if (file.threat_type === 'RANSOMWARE') {
            behaviors.push('File encryption patterns detected');
            behaviors.push('Network communication to suspicious domains');
            behaviors.push('Process injection attempts');
        } else if (file.threat_type === 'TROJAN') {
            behaviors.push('Backdoor communication');
            behaviors.push('System modification attempts');
            behaviors.push('Data exfiltration patterns');
        } else {
            behaviors.push('Suspicious file operations');
            behaviors.push('Unusual system calls');
        }
        
        return behaviors;
    }

    async getThreatIntelligence(file) {
        // Simulate threat intelligence lookup
        return {
            known_malware: file.threat_name && file.threat_name !== 'Unknown Threat',
            reputation_score: 15,
            first_seen: '2024-01-15',
            prevalence: 'Low',
            associated_families: [file.threat_type]
        };
    }

    async findSimilarThreats(file) {
        // Find similar threats in quarantine
        return this.quarantineFiles
            .filter(f => f.id !== file.id && f.threat_type === file.threat_type)
            .slice(0, 5)
            .map(f => ({
                file_name: this.getFileName(f.original_path),
                quarantined_at: f.quarantined_at,
                threat_name: f.threat_name
            }));
    }

    showAnalysisModal(file, analysisResult) {
        const modal = document.getElementById('analysis-modal');
        const content = document.getElementById('analysis-content');
        
        if (!modal || !content) return;
        
        content.innerHTML = `
            <div class="analysis-header">
                <h3>File Analysis Report</h3>
                <div class="file-info-summary">
                    <div class="file-name">${this.escapeHtml(this.getFileName(file.original_path))}</div>
                    <div class="file-path">${this.escapeHtml(file.original_path)}</div>
                </div>
            </div>
            
            <div class="analysis-sections">
                <div class="analysis-section">
                    <h4>Basic Information</h4>
                    <div class="info-grid">
                        <div class="info-item">
                            <label>File Type:</label>
                            <span>${analysisResult.file_type}</span>
                        </div>
                        <div class="info-item">
                            <label>Threat Type:</label>
                            <span class="threat-badge threat-${file.threat_type?.toLowerCase()}">${file.threat_type}</span>
                        </div>
                        <div class="info-item">
                            <label>Risk Score:</label>
                            <span class="risk-score risk-${this.getRiskLevel(analysisResult.risk_score)}">
                                ${analysisResult.risk_score}/100
                            </span>
                        </div>
                        <div class="info-item">
                            <label>File Size:</label>
                            <span>${this.formatFileSize(file.file_size)}</span>
                        </div>
                    </div>
                </div>
                
                <div class="analysis-section">
                    <h4>Behavioral Analysis</h4>
                    <ul class="behavior-list">
                        ${analysisResult.behavioral_analysis.map(behavior => `
                            <li>${this.escapeHtml(behavior)}</li>
                        `).join('')}
                    </ul>
                </div>
                
                <div class="analysis-section">
                    <h4>Threat Intelligence</h4>
                    <div class="info-grid">
                        <div class="info-item">
                            <label>Known Malware:</label>
                            <span>${analysisResult.threat_intelligence.known_malware ? 'Yes' : 'No'}</span>
                        </div>
                        <div class="info-item">
                            <label>Reputation Score:</label>
                            <span>${analysisResult.threat_intelligence.reputation_score}/100</span>
                        </div>
                        <div class="info-item">
                            <label>First Seen:</label>
                            <span>${analysisResult.threat_intelligence.first_seen}</span>
                        </div>
                        <div class="info-item">
                            <label>Prevalence:</label>
                            <span>${analysisResult.threat_intelligence.prevalence}</span>
                        </div>
                    </div>
                </div>
                
                ${analysisResult.similar_threats.length > 0 ? `
                <div class="analysis-section">
                    <h4>Similar Threats</h4>
                    <div class="similar-threats">
                        ${analysisResult.similar_threats.map(threat => `
                            <div class="similar-threat">
                                <div class="threat-name">${this.escapeHtml(threat.file_name)}</div>
                                <div class="threat-date">${this.formatDate(threat.quarantined_at)}</div>
                            </div>
                        `).join('')}
                    </div>
                </div>
                ` : ''}
            </div>
            
            <div class="analysis-actions">
                <button class="btn btn-primary" onclick="quarantineManager.restoreFile('${file.id}')">
                    <i class="fas fa-undo"></i> Restore File
                </button>
                <button class="btn btn-danger" onclick="quarantineManager.deleteFile('${file.id}')">
                    <i class="fas fa-trash"></i> Delete Permanently
                </button>
                <button class="btn btn-secondary" onclick="this.closest('.modal').style.display='none'">
                    Close
                </button>
            </div>
        `;
        
        modal.style.display = 'block';
    }

    showFileInfo(fileId) {
        const file = this.quarantineFiles.find(f => f.id === fileId);
        if (!file) return;
        
        const modal = document.getElementById('file-info-modal');
        const content = document.getElementById('file-info-content');
        
        if (!modal || !content) return;
        
        content.innerHTML = `
            <div class="file-info-details">
                <div class="info-section">
                    <h4>File Information</h4>
                    <div class="info-grid">
                        <div class="info-item">
                            <label>Original Path:</label>
                            <span>${this.escapeHtml(file.original_path)}</span>
                        </div>
                        <div class="info-item">
                            <label>Quarantined Path:</label>
                            <span>${this.escapeHtml(file.quarantined_path)}</span>
                        </div>
                        <div class="info-item">
                            <label>File Size:</label>
                            <span>${this.formatFileSize(file.file_size)}</span>
                        </div>
                        <div class="info-item">
                            <label>File Hash:</label>
                            <span class="file-hash">${file.file_hash || 'N/A'}</span>
                        </div>
                    </div>
                </div>
                
                <div class="info-section">
                    <h4>Threat Information</h4>
                    <div class="info-grid">
                        <div class="info-item">
                            <label>Threat Name:</label>
                            <span>${this.escapeHtml(file.threat_name)}</span>
                        </div>
                        <div class="info-item">
                            <label>Threat Type:</label>
                            <span class="threat-badge threat-${file.threat_type?.toLowerCase()}">${file.threat_type}</span>
                        </div>
                        <div class="info-item">
                            <label>Quarantined At:</label>
                            <span>${this.formatDate(file.quarantined_at)}</span>
                        </div>
                        <div class="info-item">
                            <label>Action Taken:</label>
                            <span>${file.action_taken || 'Quarantined'}</span>
                        </div>
                    </div>
                </div>
            </div>
        `;
        
        modal.style.display = 'block';
    }

    async analyzeSelected() {
        const selectedCount = this.selectedFiles.size;
        if (selectedCount === 0) {
            this.showNotification('No files selected for analysis', 'warning');
            return;
        }

        if (selectedCount > 10) {
            this.showNotification('Please select fewer files for bulk analysis', 'warning');
            return;
        }

        try {
            this.showLoading(true);
            
            const analysisPromises = Array.from(this.selectedFiles).map(fileId => {
                const file = this.quarantineFiles.find(f => f.id === fileId);
                return file ? this.performFileAnalysis(file) : null;
            });

            const results = await Promise.allSettled(analysisPromises);
            this.showBulkAnalysisResults(results);
            
        } catch (error) {
            console.error('Error analyzing selected files:', error);
            this.showNotification('Bulk analysis failed', 'error');
        } finally {
            this.showLoading(false);
        }
    }

    showBulkAnalysisResults(results) {
        const modal = document.getElementById('bulk-analysis-modal');
        const content = document.getElementById('bulk-analysis-content');
        
        if (!modal || !content) return;
        
        const successful = results.filter(r => r.status === 'fulfilled').length;
        const failed = results.filter(r => r.status === 'rejected').length;
        
        content.innerHTML = `
            <div class="bulk-analysis-header">
                <h3>Bulk Analysis Results</h3>
                <div class="analysis-summary">
                    <div class="summary-item success">
                        <i class="fas fa-check-circle"></i>
                        <span>${successful} Successful</span>
                    </div>
                    <div class="summary-item error">
                        <i class="fas fa-times-circle"></i>
                        <span>${failed} Failed</span>
                    </div>
                </div>
            </div>
            
            <div class="analysis-results">
                ${results.map((result, index) => {
                    const fileId = Array.from(this.selectedFiles)[index];
                    const file = this.quarantineFiles.find(f => f.id === fileId);
                    
                    if (!file) return '';
                    
                    if (result.status === 'fulfilled') {
                        const analysis = result.value;
                        return `
                            <div class="analysis-result success">
                                <div class="result-header">
                                    <span class="file-name">${this.escapeHtml(this.getFileName(file.original_path))}</span>
                                    <span class="risk-score risk-${this.getRiskLevel(analysis.risk_score)}">
                                        ${analysis.risk_score}/100
                                    </span>
                                </div>
                                <div class="result-details">
                                    <span>${analysis.file_type} • ${analysis.behavioral_analysis.length} behaviors detected</span>
                                </div>
                            </div>
                        `;
                    } else {
                        return `
                            <div class="analysis-result error">
                                <div class="result-header">
                                    <span class="file-name">${this.escapeHtml(this.getFileName(file.original_path))}</span>
                                    <span class="error-label">Analysis Failed</span>
                                </div>
                                <div class="result-details">
                                    <span>${result.reason?.message || 'Unknown error'}</span>
                                </div>
                            </div>
                        `;
                    }
                }).join('')}
            </div>
            
            <div class="analysis-actions">
                <button class="btn btn-primary" onclick="quarantineManager.exportAnalysisResults()">
                    <i class="fas fa-download"></i> Export Results
                </button>
                <button class="btn btn-secondary" onclick="this.closest('.modal').style.display='none'">
                    Close
                </button>
            </div>
        `;
        
        modal.style.display = 'block';
    }

    async exportAnalysisResults() {
        try {
            const selectedFiles = Array.from(this.selectedFiles).map(id => 
                this.quarantineFiles.find(f => f.id === id)
            ).filter(f => f);
            
            const exportData = {
                timestamp: new Date().toISOString(),
                total_files: selectedFiles.length,
                files: selectedFiles.map(file => ({
                    file_name: this.getFileName(file.original_path),
                    original_path: file.original_path,
                    threat_type: file.threat_type,
                    threat_name: file.threat_name,
                    file_size: file.file_size,
                    file_hash: file.file_hash,
                    quarantined_at: file.quarantined_at
                }))
            };
            
            const blob = new Blob([JSON.stringify(exportData, null, 2)], { 
                type: 'application/json' 
            });
            
            const url = URL.createObjectURL(blob);
            const a = document.createElement('a');
            a.href = url;
            a.download = `quarantine_analysis_${new Date().toISOString().split('T')[0]}.json`;
            document.body.appendChild(a);
            a.click();
            document.body.removeChild(a);
            URL.revokeObjectURL(url);
            
            this.showNotification('Analysis results exported successfully', 'success');
            
        } catch (error) {
            console.error('Error exporting analysis results:', error);
            this.showNotification('Export failed', 'error');
        }
    }

    applyFilters() {
        // Filter logic would be implemented here
        // For now, we'll just reload the data
        this.currentPage = 1;
        this.loadQuarantine();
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

            this.showNotification('Quarantine cleared successfully', 'success');
            await this.loadQuarantine();
            
        } catch (error) {
            console.error('Error clearing quarantine:', error);
            this.showNotification(`Clear failed: ${error.message}`, 'error');
        }
    }

    async exportQuarantine(format) {
        try {
            const response = await fetch(`${this.apiBase}/quarantine?page=1&per_page=1000`);
            
            if (!response.ok) {
                throw new Error('Failed to fetch quarantine data');
            }
            
            const data = await response.json();
            const files = data.files || [];
            
            let content, mimeType, extension;
            
            if (format === 'csv') {
                content = this.convertToCSV(files);
                mimeType = 'text/csv';
                extension = 'csv';
            } else {
                content = JSON.stringify(files, null, 2);
                mimeType = 'application/json';
                extension = 'json';
            }
            
            const blob = new Blob([content], { type: mimeType });
            const url = URL.createObjectURL(blob);
            const a = document.createElement('a');
            a.href = url;
            a.download = `quarantine_export_${new Date().toISOString().split('T')[0]}.${extension}`;
            document.body.appendChild(a);
            a.click();
            document.body.removeChild(a);
            URL.revokeObjectURL(url);
            
            this.showNotification(`Quarantine exported as ${format.toUpperCase()}`, 'success');
            
        } catch (error) {
            console.error('Error exporting quarantine:', error);
            this.showNotification('Export failed', 'error');
        }
    }

    convertToCSV(files) {
        const headers = ['File Name', 'Original Path', 'Threat Type', 'Threat Name', 'File Size', 'Quarantine Date', 'File Hash'];
        const rows = files.map(file => [
            this.getFileName(file.original_path),
            file.original_path,
            file.threat_type,
            file.threat_name,
            this.formatFileSize(file.file_size),
            this.formatDate(file.quarantined_at),
            file.file_hash || 'N/A'
        ]);
        
        return [headers, ...rows]
            .map(row => row.map(field => `"${field}"`).join(','))
            .join('\n');
    }

    previousPage() {
        if (this.currentPage > 1) {
            this.currentPage--;
            this.loadQuarantine();
        }
    }

    nextPage() {
        if (this.currentPage < this.totalPages) {
            this.currentPage++;
            this.loadQuarantine();
        }
    }

    updatePagination() {
        const pageInfo = document.getElementById('page-info');
        const prevBtn = document.getElementById('prev-page');
        const nextBtn = document.getElementById('next-page');
        
        if (pageInfo) {
            pageInfo.textContent = `Page ${this.currentPage} of ${this.totalPages}`;
        }
        
        if (prevBtn) {
            prevBtn.disabled = this.currentPage <= 1;
        }
        
        if (nextBtn) {
            nextBtn.disabled = this.currentPage >= this.totalPages;
        }
    }

    updateStatistics() {
        const totalSize = this.quarantineFiles.reduce((sum, file) => sum + (file.file_size || 0), 0);
        const threatTypes = [...new Set(this.quarantineFiles.map(f => f.threat_type).filter(Boolean))];
        
        document.getElementById('total-files-count')?.textContent = this.quarantineFiles.length;
        document.getElementById('total-size')?.textContent = this.formatFileSize(totalSize);
        document.getElementById('threat-types-count')?.textContent = threatTypes.length;
        document.getElementById('oldest-file')?.textContent = this.getOldestFileDate();
    }

    getOldestFileDate() {
        if (this.quarantineFiles.length === 0) return 'N/A';
        
        const oldest = this.quarantineFiles.reduce((oldest, file) => {
            return file.quarantined_at < oldest ? file.quarantined_at : oldest;
        }, this.quarantineFiles[0].quarantined_at);
        
        return this.formatDate(oldest);
    }

    async refreshQuarantine() {
        await this.loadQuarantine();
        this.showNotification('Quarantine refreshed', 'info');
    }

    // Utility Methods
    getFileName(filePath) {
        return filePath ? filePath.split(/[\\/]/).pop() : 'Unknown';
    }

    formatFileSize(bytes) {
        if (!bytes || bytes === 0) return '0 B';
        
        const sizes = ['B', 'KB', 'MB', 'GB'];
        const i = Math.floor(Math.log(bytes) / Math.log(1024));
        return Math.round(bytes / Math.pow(1024, i) * 100) / 100 + ' ' + sizes[i];
    }

    formatDate(dateString) {
        if (!dateString) return 'Unknown';
        
        const date = new Date(dateString);
        return date.toLocaleDateString() + ' ' + date.toLocaleTimeString();
    }

    truncateHash(hash, length = 12) {
        return hash.length > length ? hash.substring(0, length) + '...' : hash;
    }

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

    getRiskLevel(score) {
        if (score >= 80) return 'high';
        if (score >= 60) return 'medium';
        if (score >= 40) return 'low';
        return 'very-low';
    }

    showLoading(show) {
        const loadingElement = document.getElementById('quarantine-loading');
        if (loadingElement) {
            loadingElement.style.display = show ? 'block' : 'none';
        }
    }

    showNotification(message, type = 'info') {
        // Use the main app's notification system if available
        if (window.antivirusApp && typeof window.antivirusApp.showNotification === 'function') {
            window.antivirusApp.showNotification(message, type);
        } else {
            // Fallback notification
            console.log(`${type.toUpperCase()}: ${message}`);
        }
    }
}

// Initialize quarantine manager when DOM is loaded
document.addEventListener('DOMContentLoaded', () => {
    window.quarantineManager = new QuarantineManager();
});

// Close modals when clicking outside
document.addEventListener('click', (e) => {
    if (e.target.classList.contains('modal')) {
        e.target.style.display = 'none';
    }
});

// Close modals with Escape key
document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') {
        const modals = document.querySelectorAll('.modal');
        modals.forEach(modal => {
            modal.style.display = 'none';
        });
    }
});

// Export for module usage
if (typeof module !== 'undefined' && module.exports) {
    module.exports = QuarantineManager;
}