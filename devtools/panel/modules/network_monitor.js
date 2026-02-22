// Network Monitor Module — Phase 9: Full Security Header Analysis + CORS Detection
import { PATTERNS } from '../../../utils/patterns.js';

export class NetworkMonitor {
    constructor(tableBody, detailsPanel) {
        this.tableBody = tableBody;
        this.detailsPanel = detailsPanel;
        this.requests = [];
        this.onEndpointFound = null;
        this.onSecurityIssue = null;
        this.onAnything = null;
        this.onGraphQL = null;
    }

    startCapture() {
        chrome.devtools.network.onRequestFinished.addListener(this.handleRequest.bind(this));
    }

    handleRequest(request) {
        if (this.isNoise(request.request.url)) return;

        this.requests.push(request);

        // Notify Endpoint Manager
        if (this.onEndpointFound) {
            this.onEndpointFound(request.request.url, request.request.method);
        }

        // Notify GraphQL Detector
        if (this.onGraphQL) {
            const body = request.request.postData ? request.request.postData.text : null;
            this.onGraphQL(request.request.url, body);
        }

        // Notify Fingerprinter
        if (this.onAnything) {
            this.onAnything(request);
        }

        const analysis = this.analyzeRequest(request);

        if (analysis.length > 0 && this.onSecurityIssue) {
            analysis.forEach(issue => this.onSecurityIssue(issue));
        }

        this.renderRow(request, analysis);
    }

    isNoise(url) {
        // Fixed: use the top-level imported PATTERNS, not require()
        return PATTERNS.noise.some(regex => regex.test(url));
    }

    analyzeRequest(request) {
        const issues = [];
        const headers = request.response.headers || [];
        const isHTML = (request.response.content.mimeType || '').includes('html');
        const isJSON = (request.response.content.mimeType || '').includes('json');

        // --- 1. URL Parameter Analysis ---
        try {
            const urlObj = new URL(request.request.url);
            urlObj.searchParams.forEach((val, key) => {
                if (PATTERNS.idor.some(r => r.test(key))) {
                    issues.push({ type: 'IDOR', label: `Param: ${key}` });
                }
                if (PATTERNS.xss_params.some(r => r.test(key))) {
                    issues.push({ type: 'XSS?', label: `Reflect?: ${key}` });
                }
            });
        } catch (e) { }

        // --- 2. Auth Status Codes ---
        if (request.response.status === 401) issues.push({ type: 'Auth', label: 'Unauthenticated (401)' });
        if (request.response.status === 403) issues.push({ type: 'Auth', label: 'Forbidden (403) — Try to bypass' });

        // --- 3. Security Headers Scorecard ---
        const getHeader = (name) => headers.find(h => h.name.toLowerCase() === name.toLowerCase());

        if (isHTML) {
            // CSP
            const csp = getHeader('content-security-policy');
            if (!csp) {
                issues.push({ type: 'CSP', label: 'Missing' });
            } else if (/unsafe-inline|unsafe-eval|\*/i.test(csp.value)) {
                issues.push({ type: 'CSP', label: 'Weak — Contains unsafe directives' });
            }

            // HSTS
            const hsts = getHeader('strict-transport-security');
            if (!hsts) {
                issues.push({ type: 'HSTS', label: 'Missing — HTTP Downgrade risk' });
            }

            // X-Frame-Options (Clickjacking)
            const xfo = getHeader('x-frame-options');
            if (!xfo) {
                issues.push({ type: 'Clickjack', label: 'X-Frame-Options Missing' });
            }

            // X-Content-Type-Options (MIME Sniffing)
            const xcto = getHeader('x-content-type-options');
            if (!xcto || xcto.value.toLowerCase() !== 'nosniff') {
                issues.push({ type: 'MIMESniff', label: 'X-Content-Type-Options Missing or Weak' });
            }
        }

        // --- 4. CORS Misconfiguration (Advanced) ---
        const acao = getHeader('access-control-allow-origin');
        const acac = getHeader('access-control-allow-credentials');
        if (acao) {
            if (acao.value === '*') {
                issues.push({ type: 'CORS', label: 'Wildcard (*) — Allows any origin to read response' });
            }
            if (acao.value !== '*' && acac && acac.value.toLowerCase() === 'true') {
                // This is the DANGEROUS combination: reflects origin + allows credentials
                issues.push({ type: 'CORS', label: `⚠️ CRITICAL: Origin="${acao.value}" + Credentials=true — Account takeover risk` });
            }
        }

        // --- 5. Response Body Analysis ---
        if (isJSON && request.response.content.text) {
            if (PATTERNS.interesting_keys.some(r => r.test(request.response.content.text))) {
                issues.push({ type: 'Info', label: 'Interesting keys in JSON response' });
            }
        }

        // Source Map Leak detection in JS
        if ((request.response.content.mimeType || '').includes('javascript') && request.response.content.text) {
            if (/\/\/# sourceMappingURL=/i.test(request.response.content.text)) {
                issues.push({ type: 'SourceMap', label: 'Source Map leak — full source code may be available!' });
            }
        }

        return issues;
    }

    renderRow(request, analysis = []) {
        const row = document.createElement('tr');

        const methodCell = document.createElement('td');
        methodCell.textContent = request.request.method;

        const urlCell = document.createElement('td');

        const statusCell = document.createElement('td');
        statusCell.textContent = request.response.status;
        if (request.response.status >= 400) {
            statusCell.style.color = 'var(--danger)';
        } else if (request.response.status >= 200 && request.response.status < 300) {
            statusCell.style.color = 'var(--accent)';
        }

        const typeCell = document.createElement('td');
        typeCell.textContent = (request.response.content.mimeType || '').split(';')[0];

        const sizeCell = document.createElement('td');
        sizeCell.textContent = formatBytes(request.response.bodySize);

        row.appendChild(methodCell);

        // URL Cell with Alert Badges
        urlCell.innerHTML = '';
        if (analysis.length > 0) {
            const badge = document.createElement('span');
            badge.textContent = `⚠️${analysis.length}`;
            badge.title = analysis.map(i => `[${i.type}] ${i.label}`).join('\n');
            badge.style.cssText = 'cursor:help; color:var(--warning); margin-right:5px; font-size:10px;';
            urlCell.appendChild(badge);
        }
        const urlShort = request.request.url.length > 60
            ? request.request.url.substring(0, 60) + '…'
            : request.request.url;
        urlCell.appendChild(document.createTextNode(urlShort));
        urlCell.title = request.request.url;

        row.appendChild(urlCell);
        row.appendChild(statusCell);
        row.appendChild(typeCell);
        row.appendChild(sizeCell);

        row.onclick = () => this.showDetails(request);
        this.tableBody.appendChild(row);
    }

    showDetails(request) {
        const preview = document.querySelector('#request-preview');
        if (!preview) return;

        const details = {
            url: request.request.url,
            method: request.request.method,
            requestHeaders: request.request.headers,
            responseHeaders: request.response.headers,
            postData: request.request.postData,
            content: request.response.content
        };

        // JSON Pretty Print
        if (details.content?.mimeType?.includes('json') && details.content.text) {
            try {
                preview.textContent = JSON.stringify(JSON.parse(details.content.text), null, 2);
            } catch (e) {
                preview.textContent = details.content.text;
            }
        } else {
            preview.textContent = JSON.stringify(details, null, 2);
        }

        const detailsContainer = this.detailsPanel.querySelector('.details-content') || this.detailsPanel;

        let actionRow = detailsContainer.querySelector('.action-row');
        if (!actionRow) {
            actionRow = document.createElement('div');
            actionRow.className = 'action-row';
            actionRow.style.cssText = 'margin-top:10px; display:flex; gap:10px; flex-wrap:wrap;';
            detailsContainer.appendChild(actionRow);
        }
        actionRow.innerHTML = '';

        // Replay Button
        const replayBtn = document.createElement('button');
        replayBtn.textContent = 'Replay Request';
        replayBtn.className = 'primary-btn';
        replayBtn.onclick = () => this.openReplayModal(request);
        actionRow.appendChild(replayBtn);

        // Copy cURL Button
        const curlBtn = document.createElement('button');
        curlBtn.textContent = 'Copy as cURL';
        curlBtn.className = 'secondary-btn';
        curlBtn.onclick = () => {
            navigator.clipboard.writeText(this.generateCurl(request)).then(() => {
                curlBtn.textContent = 'Copied!';
                setTimeout(() => curlBtn.textContent = 'Copy as cURL', 2000);
            });
        };
        actionRow.appendChild(curlBtn);

        this.detailsPanel.classList.remove('hidden');
    }

    generateCurl(request) {
        let curl = `curl -i "${request.request.url}" -X ${request.request.method}`;
        request.request.headers.forEach(h => {
            curl += ` -H "${h.name}: ${h.value.replace(/"/g, '\\"')}"`;
        });
        if (request.request.postData?.text) {
            curl += ` -d "${request.request.postData.text.replace(/"/g, '\\"')}"`;
        }
        return curl;
    }

    openReplayModal(request) {
        const method = prompt('HTTP Method:', request.request.method);
        if (!method) return;
        const url = prompt('URL:', request.request.url);
        if (!url) return;
        let body = '';
        if (request.request.postData?.text) {
            body = prompt('Body:', request.request.postData.text) || '';
        }
        const code = `
            fetch(${JSON.stringify(url)}, {
                method: ${JSON.stringify(method)},
                headers: ${JSON.stringify(this.mapHeaders(request.request.headers))},
                body: ${body ? JSON.stringify(body) : 'null'}
            }).then(r => r.text()).then(t => console.log('[Replay]', t)).catch(console.error);
        `;
        chrome.devtools.inspectedWindow.eval(code);
        alert('Request sent! Check DevTools Console for response.');
    }

    mapHeaders(headersArr) {
        const headers = {};
        headersArr.forEach(h => {
            if (!['content-length', 'cookie', 'host'].includes(h.name.toLowerCase())) {
                headers[h.name] = h.value;
            }
        });
        return headers;
    }

    clear() {
        this.requests = [];
        this.tableBody.innerHTML = '';
        this.detailsPanel.classList.add('hidden');
    }
}

function formatBytes(bytes) {
    if (!bytes || bytes < 0) return '?';
    if (bytes < 1024) return bytes + ' B';
    return (bytes / 1024).toFixed(1) + ' KB';
}
