import { DOMAnalyzer } from './modules/dom_analyzer.js';
import { JSAnalyzer } from './modules/js_analyzer.js';
import { FormAnalyzer } from './modules/form_analyzer.js';
import { NetworkMonitor } from './modules/network_monitor.js';
import { StorageScanner } from './modules/storage_scanner.js';
import { Decoder } from './modules/decoder.js';
import { EndpointDiscovery } from './modules/endpoint_discovery.js';
import { EndpointManager } from './modules/endpoint_manager.js';
import { TechFingerprinter } from './modules/fingerprinter.js';
import { PathHunter } from './modules/path_hunter.js';
import { PayloadChest } from './modules/payloads.js';
import { SubdomainScraper } from './modules/subdomain_scraper.js';
import { GraphQLInspector } from './modules/graphql.js';

// Initialize Modules
const endpointManager = new EndpointManager(document.getElementById('endpoints-list'));

const domAnalyzer = new DOMAnalyzer(
    document.getElementById('dom-results'),
    document.getElementById('flags-list')
);
const jsAnalyzer = new JSAnalyzer(document.getElementById('js-results'));
const formAnalyzer = new FormAnalyzer(document.getElementById('inputs-results'));
const networkMonitor = new NetworkMonitor(
    document.querySelector('#network-table tbody'),
    document.getElementById('network-details')
);
// Wiring Network Monitor to Endpoint Manager & Security Alerts
networkMonitor.onEndpointFound = (url, method) => endpointManager.add(`${method} ${url}`, 'Network');
networkMonitor.onSecurityIssue = (issue) => addSecurityAlert(issue);

const storageScanner = new StorageScanner();
const decoder = new Decoder();
const endpointDiscovery = new EndpointDiscovery(
    document.getElementById('discovery-results')
);
const techFingerprinter = new TechFingerprinter(document.getElementById('tech-stack'));
const pathHunter = new PathHunter(document.getElementById('path-hunter-results'));
const payloadChest = new PayloadChest(document.getElementById('payload-chest'));
const subdomainScraper = new SubdomainScraper(document.getElementById('subdomain-results'));
const graphqlInspector = new GraphQLInspector(document.getElementById('graphql-section'));

// Chain Fingerprinter & GraphQL to Network
networkMonitor.onAnything = (req) => techFingerprinter.analyzeRequest(req);
networkMonitor.onGraphQL = (url, body) => graphqlInspector.detect(url, body);

// Security Alerts Helper
function addSecurityAlert(issue) {
    const container = document.getElementById('security-alerts');
    if (container.querySelector('.empty-state')) container.innerHTML = '';

    // Dedup check (simple)
    const id = `${issue.type}-${issue.label}`;
    if (document.getElementById(id)) return;

    const div = document.createElement('div');
    div.id = id;
    div.className = `alert-item ${issue.type === 'CSP' ? 'warning' : 'danger'}`;

    div.innerHTML = `
        <div>
            <span class="alert-type">[${issue.type}]</span>
            <span class="alert-label">${issue.label}</span>
        </div>
    `;
    container.appendChild(div);

    // Update Tab Badge
    const tab = document.querySelector('[data-tab="security"]');
    if (!tab.textContent.includes('⚠️')) tab.textContent += ' ⚠️';
}

// Tab Switching Logic
document.querySelectorAll('.tab-btn').forEach(btn => {
    btn.addEventListener('click', () => {
        // Remove active class from all buttons and contents
        document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
        document.querySelectorAll('.tab-content').forEach(c => c.classList.remove('active'));

        // Add active class to clicked button and target content
        btn.classList.add('active');
        const targetId = btn.dataset.tab;
        document.getElementById(targetId).classList.add('active');
    });
});

// Scan Button Logic
// Helper: Execute scan
const doScan = () => {
    const tabId = chrome.devtools.inspectedWindow.tabId;
    chrome.tabs.sendMessage(tabId, { action: 'SCAN_PAGE' }, (response) => {
        if (chrome.runtime.lastError) {
            // If message fails, try injecting script first
            document.getElementById('dom-results').textContent = 'Injecting script...';

            chrome.scripting.executeScript({
                target: { tabId: tabId },
                files: ['content/content_script.js']
            }, () => {
                if (chrome.runtime.lastError) {
                    document.getElementById('dom-results').textContent = 'Script injection failed: ' + chrome.runtime.lastError.message;
                } else {
                    // Retry message after injection
                    setTimeout(() => {
                        chrome.tabs.sendMessage(tabId, { action: 'SCAN_PAGE' }, (res2) => {
                            handleScanResponse(res2);
                        });
                    }, 500);
                }
            });
            return;
        }
        handleScanResponse(response);
    });
};

const handleScanResponse = (response) => {
    if (response && response.status === 'success') {
        const data = response.data;
        document.getElementById('dom-results').innerHTML = '';
        domAnalyzer.analyze(data);
        window.currentScripts = data.dom.scripts;
        window.currentDOM = data.dom.fullHTML;
        // Tech Scan
        techFingerprinter.analyzeDOM(window.currentDOM);

        storageScanner.display(data.storage);
        document.getElementById('stat-hidden').textContent = data.dom.hiddenElements.length;
        document.getElementById('stat-js').textContent = data.dom.scripts.length;
    } else {
        document.getElementById('dom-results').textContent = 'Scan failed. Try refreshing the page.';
    }
};

// Start
document.getElementById('scan-btn').addEventListener('click', doScan);
document.getElementById('dom-results').textContent = 'Scanning...';
doScan();

// JS Scan Btn
document.getElementById('scan-js-btn').addEventListener('click', () => {
    if (window.currentScripts) {
        jsAnalyzer.analyze(window.currentScripts);
    } else {
        document.getElementById('js-results').innerHTML = 'Run "Scan Page" first to identify scripts.';
    }
});

// Inputs Scan Btn
document.getElementById('scan-inputs-btn').addEventListener('click', () => {
    if (window.currentDOM) {
        formAnalyzer.analyze(window.currentDOM);
    } else {
        document.getElementById('inputs-results').innerHTML = 'Run "Scan Page" first to capture DOM.';
    }
});

// Clear Button
document.getElementById('clear-btn').addEventListener('click', () => {
    document.getElementById('dom-results').innerHTML = '';
    document.getElementById('flags-list').innerHTML = '<div class="empty-state">No flags found yet.</div>';
    document.getElementById('security-alerts').innerHTML = '<div class="empty-state">No active security alerts.</div>';
    networkMonitor.clear();
    endpointManager.clear();
    document.getElementById('stat-hidden').textContent = '0';
    document.getElementById('stat-js').textContent = '0';
    document.getElementById('stat-network').textContent = '0';
});

// Network Clear
document.getElementById('clear-network').addEventListener('click', () => {
    networkMonitor.clear();
});

// Discovery Btn
document.getElementById('start-discovery-btn').addEventListener('click', () => {
    // get current URL
    chrome.devtools.inspectedWindow.eval('window.location.origin', (result, isException) => {
        if (!isException && result) {
            // SMART SCAN: Pass detected technologies
            const techs = techFingerprinter.technologies || new Set();
            pathHunter.scan(result, techs);

            subdomainScraper.scan(window.currentDOM || '', new URL(result).hostname);
            endpointDiscovery.scan(result);
        } else {
            document.getElementById('discovery-results').textContent = 'Could not get current origin.';
        }
    });
});

// Start Network Monitoring
networkMonitor.startCapture();

console.log('Panel loaded.');
