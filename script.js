// Wait for DOM to be fully loaded
document.addEventListener('DOMContentLoaded', function() {
    // Initialize the app
    initApp();
});

// Main initialization function
function initApp() {
    // Get DOM elements with null checks
    const urlInput = document.getElementById('urlInput');
    const checkBtn = document.getElementById('checkBtn');
    const exampleBtns = document.querySelectorAll('.example-btn');
    
    // Add event listeners only if elements exist
    if (checkBtn) {
        checkBtn.addEventListener('click', analyzeURL);
    }
    
    if (urlInput) {
        urlInput.addEventListener('keypress', function(e) {
            if (e.key === 'Enter') {
                analyzeURL();
            }
        });
    }
    
    // Add example button listeners
    if (exampleBtns.length > 0) {
        exampleBtns.forEach(btn => {
            btn.addEventListener('click', function() {
                const url = this.getAttribute('data-url');
                if (url && urlInput) {
                    urlInput.value = url;
                    analyzeURL();
                }
            });
        });
    }
}

// Phishing Detector Class
class PhishingDetector {
    constructor() {
        this.suspiciousTLDs = ['tk', 'ml', 'ga', 'cf', 'click', 'loan', 'work', 'date', 'win', 'review', 'top', 'gq'];
        this.urlShorteners = [
            'bit.ly', 'tinyurl', 'goo.gl', 'ow.ly', 'is.gd', 'buff.ly', 
            'adf.ly', 'cutt.ly', 'short.link', 'tiny.cc', 'tr.im', 'v.gd'
        ];
        this.suspiciousWords = [
            'secure', 'account', 'verify', 'login', 'signin', 'banking',
            'paypal', 'amazon', 'apple', 'microsoft', 'google', 'confirm',
            'security', 'wallet', 'password', 'update', 'authenticate',
            'verification', 'unlock', 'restore', 'limited'
        ];
    }

    validateUrl(url) {
        if (!url || url.trim() === '') {
            return false;
        }
        
        // Basic URL validation
        try {
            const urlString = url.trim().toLowerCase();
            // Add protocol if missing for validation
            const testUrl = urlString.startsWith('http') ? urlString : 'https://' + urlString;
            new URL(testUrl);
            return true;
        } catch {
            return false;
        }
    }

    normalizeUrl(url) {
        let cleanUrl = url.trim().toLowerCase();
        // Add https if no protocol specified
        if (!cleanUrl.startsWith('http://') && !cleanUrl.startsWith('https://')) {
            cleanUrl = 'https://' + cleanUrl;
        }
        return cleanUrl;
    }

    extractDomain(url) {
        try {
            const urlObj = new URL(url);
            return urlObj.hostname;
        } catch {
            return url;
        }
    }

    analyze(url) {
        if (!this.validateUrl(url)) {
            return null;
        }

        const normalizedUrl = this.normalizeUrl(url);
        const domain = this.extractDomain(normalizedUrl);
        
        const checks = [
            this.checkProtocol(normalizedUrl),
            this.checkHttpsInDomain(normalizedUrl),
            this.checkIpAddress(domain),
            this.checkUrlShortener(domain),
            this.checkSuspiciousWords(normalizedUrl),
            this.checkSubdomains(domain),
            this.checkSuspiciousTLD(domain),
            this.checkSpecialChars(normalizedUrl),
            this.checkUrlLength(normalizedUrl)
        ];

        // Calculate risk score
        const totalScore = checks.reduce((sum, check) => sum + check.score, 0);
        const riskScore = Math.min(Math.round(totalScore), 100);
        
        // Determine risk level
        let riskLevel;
        if (riskScore < 20) {
            riskLevel = { name: 'Low Risk', class: 'safe', icon: '✅', recommendation: 'This link appears safe to visit' };
        } else if (riskScore < 50) {
            riskLevel = { name: 'Medium Risk', class: 'warning', icon: '⚠️', recommendation: 'Exercise caution with this link' };
        } else {
            riskLevel = { name: 'High Risk', class: 'danger', icon: '🚫', recommendation: 'DO NOT visit - this appears to be a phishing link' };
        }

        // Filter issues (only non-passing checks)
        const issues = checks.filter(check => check.status !== 'pass');

        return {
            url: normalizedUrl,
            domain: domain,
            riskScore: riskScore,
            riskLevel: riskLevel,
            issues: issues,
            allChecks: checks
        };
    }

    // Individual checks
    checkProtocol(url) {
        if (url.startsWith('https://')) {
            return { name: 'HTTPS', status: 'pass', score: 0, description: 'Secure connection', icon: '🔒' };
        }
        return { name: 'HTTPS', status: 'fail', score: 30, description: 'No HTTPS - connection not secure', icon: '🔓' };
    }

    checkHttpsInDomain(url) {
        if (url.includes('https') && !url.startsWith('https://')) {
            return { name: 'HTTPS in URL', status: 'fail', score: 25, description: '"https" in domain name (common trick)', icon: '🎭' };
        }
        return { name: 'HTTPS in URL', status: 'pass', score: 0, description: 'No "https" in domain', icon: '✅' };
    }

    checkIpAddress(domain) {
        if (/\d+\.\d+\.\d+\.\d+/.test(domain)) {
            return { name: 'IP Address', status: 'fail', score: 40, description: 'Uses IP address instead of domain name', icon: '🌐' };
        }
        return { name: 'IP Address', status: 'pass', score: 0, description: 'Uses proper domain name', icon: '✅' };
    }

    checkUrlShortener(domain) {
        const isShortener = this.urlShorteners.some(s => domain.includes(s));
        if (isShortener) {
            return { name: 'URL Shortener', status: 'warn', score: 20, description: 'Uses link shortening service', icon: '🔗' };
        }
        return { name: 'URL Shortener', status: 'pass', score: 0, description: 'Direct link', icon: '✅' };
    }

    checkSuspiciousWords(url) {
        const found = this.suspiciousWords.filter(word => url.includes(word));
        if (found.length > 2) {
            return { name: 'Suspicious Keywords', status: 'fail', score: 35, description: `Multiple suspicious words: ${found.slice(0,3).join(', ')}`, icon: '⚠️' };
        } else if (found.length > 0) {
            return { name: 'Suspicious Keywords', status: 'warn', score: 15, description: `Found: ${found.join(', ')}`, icon: '⚠️' };
        }
        return { name: 'Suspicious Keywords', status: 'pass', score: 0, description: 'No suspicious keywords', icon: '✅' };
    }

    checkSubdomains(domain) {
        const parts = domain.split('.');
        const subdomainCount = parts.length - 2;
        
        if (subdomainCount > 3) {
            return { name: 'Subdomains', status: 'fail', score: 25, description: `${subdomainCount} subdomains - unusually many`, icon: '🔀' };
        } else if (subdomainCount > 1) {
            return { name: 'Subdomains', status: 'warn', score: 10, description: `${subdomainCount} subdomains`, icon: '🔀' };
        }
        return { name: 'Subdomains', status: 'pass', score: 0, description: 'Normal subdomain count', icon: '✅' };
    }

    checkSuspiciousTLD(domain) {
        const tld = domain.split('.').pop();
        if (this.suspiciousTLDs.includes(tld)) {
            return { name: 'Top-Level Domain', status: 'warn', score: 15, description: `Suspicious TLD: .${tld}`, icon: '🔤' };
        }
        return { name: 'Top-Level Domain', status: 'pass', score: 0, description: 'Common TLD', icon: '✅' };
    }

    checkSpecialChars(url) {
        if (url.includes('@')) {
            return { name: 'Special Characters', status: 'fail', score: 30, description: 'Contains @ symbol - can hide real domain', icon: '@' };
        }
        if (url.includes('//') && url.indexOf('//') !== url.indexOf('://') + 1) {
            return { name: 'Special Characters', status: 'warn', score: 15, description: 'Multiple slashes - unusual', icon: '/' };
        }
        return { name: 'Special Characters', status: 'pass', score: 0, description: 'No suspicious characters', icon: '✅' };
    }

    checkUrlLength(url) {
        if (url.length > 200) {
            return { name: 'URL Length', status: 'fail', score: 20, description: 'Extremely long URL', icon: '📏' };
        } else if (url.length > 100) {
            return { name: 'URL Length', status: 'warn', score: 10, description: 'Unusually long URL', icon: '📏' };
        }
        return { name: 'URL Length', status: 'pass', score: 0, description: 'Normal length', icon: '📏' };
    }
}

// Initialize detector
const detector = new PhishingDetector();

// Main analysis function
function analyzeURL() {
    // Get elements with null check
    const urlInput = document.getElementById('urlInput');
    const loadingEl = document.getElementById('loading');
    const resultsEl = document.getElementById('results');
    const errorEl = document.getElementById('error');
    
    if (!urlInput || !loadingEl || !resultsEl || !errorEl) {
        console.error('Required elements not found');
        return;
    }
    
    const url = urlInput.value.trim();
    
    // Validate URL
    if (!detector.validateUrl(url)) {
        // Show error
        loadingEl.classList.add('hidden');
        resultsEl.classList.add('hidden');
        errorEl.classList.remove('hidden');
        return;
    }
    
    // Hide error if showing
    errorEl.classList.add('hidden');
    
    // Show loading
    loadingEl.classList.remove('hidden');
    resultsEl.classList.add('hidden');
    
    // Simulate network delay for better UX
    setTimeout(() => {
        const result = detector.analyze(url);
        
        if (result) {
            displayResults(result);
            loadingEl.classList.add('hidden');
            resultsEl.classList.remove('hidden');
        } else {
            // Show error if analysis failed
            loadingEl.classList.add('hidden');
            errorEl.classList.remove('hidden');
        }
    }, 600);
}

// Display results function
function displayResults(result) {
    // Get elements with null checks
    const elements = {
        icon: document.getElementById('resultIcon'),
        title: document.getElementById('resultTitle'),
        subtitle: document.getElementById('resultSubtitle'),
        riskScore: document.getElementById('riskScore'),
        progressFill: document.getElementById('progressFill'),
        checksList: document.getElementById('checksList'),
        recommendation: document.getElementById('recommendation')
    };
    
    // Check if all elements exist
    for (let [key, element] of Object.entries(elements)) {
        if (!element) {
            console.error(`Element not found: ${key}`);
            return;
        }
    }
    
    // Update icon and title
    elements.icon.className = `result-icon ${result.riskLevel.class}`;
    elements.icon.innerHTML = result.riskLevel.icon;
    elements.title.textContent = result.riskLevel.name;
    elements.subtitle.textContent = `Domain: ${result.domain}`;
    
    // Update risk score
    elements.riskScore.textContent = result.riskScore + '%';
    elements.progressFill.style.width = result.riskScore + '%';
    
    // Color the progress bar
    if (result.riskScore < 20) {
        elements.progressFill.style.background = '#10b981';
    } else if (result.riskScore < 50) {
        elements.progressFill.style.background = '#f59e0b';
    } else {
        elements.progressFill.style.background = '#ef4444';
    }
    
    // Update checks list
    if (result.issues.length === 0) {
        elements.checksList.innerHTML = `
            <div class="check-item pass">
                <span class="check-icon">✅</span>
                <div class="check-content">
                    <div class="check-name">All checks passed</div>
                    <div class="check-desc">No suspicious indicators detected</div>
                </div>
            </div>
        `;
    } else {
        elements.checksList.innerHTML = result.issues.map(issue => `
            <div class="check-item ${issue.status}">
                <span class="check-icon">${issue.icon}</span>
                <div class="check-content">
                    <div class="check-name">${issue.name}</div>
                    <div class="check-desc">${issue.description}</div>
                </div>
            </div>
        `).join('');
    }
    
    // Update recommendation
    elements.recommendation.className = `recommendation-box ${result.riskLevel.class}`;
    elements.recommendation.textContent = result.riskLevel.recommendation;
}

// Reset app function
function resetApp() {
    const urlInput = document.getElementById('urlInput');
    const loadingEl = document.getElementById('loading');
    const resultsEl = document.getElementById('results');
    const errorEl = document.getElementById('error');
    
    if (urlInput) urlInput.value = '';
    if (loadingEl) loadingEl.classList.add('hidden');
    if (resultsEl) resultsEl.classList.add('hidden');
    if (errorEl) errorEl.classList.add('hidden');
}

// Export for global access (needed for onclick handlers)
window.analyzeURL = analyzeURL;
window.resetApp = resetApp;
