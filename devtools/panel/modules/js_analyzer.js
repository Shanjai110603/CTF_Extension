// JS Analyzer Module
import { searchForFlags, PATTERNS } from '../../../utils/patterns.js';

export class JSAnalyzer {
    constructor(resultsContainer) {
        this.container = resultsContainer;
    }

    async analyze(scripts) {
        this.container.innerHTML = 'Reading all JavaScript files to find secrets...';
        const results = [];

        // Add extra patterns for JS secrets
        const secretPatterns = [
            { name: 'API Key', regex: /api_key\s*[:=]\s*['"]([a-zA-Z0-9_\-]{20,})['"]/yi },
            { name: 'Secret', regex: /secret\s*[:=]\s*['"]([a-zA-Z0-9_\-]{20,})['"]/yi },
            { name: 'Token', regex: /token\s*[:=]\s*['"]([a-zA-Z0-9_\-]{20,})['"]/yi },
            { name: 'AWS Key', regex: /AKIA[0-9A-Z]{16}/g },
            { name: 'Authorization', regex: /Bearer\s+[a-zA-Z0-9\-\._~\+\/]+=*/i }
        ];

        for (const url of scripts) {
            try {
                if (url === 'inline') continue; // Skip inline for now (analyzed in DOM)

                const response = await fetch(url);
                const text = await response.text();

                // Check for Flags
                const flags = searchForFlags(text);

                // Check for Secrets
                const secrets = [];
                secretPatterns.forEach(p => {
                    const match = text.match(p.regex);
                    if (match) {
                        secrets.push({ type: p.name, value: match[0].substring(0, 50) + '...' });
                    }
                });

                if (flags.length > 0 || secrets.length > 0) {
                    results.push({ url, flags, secrets });
                }

            } catch (e) {
                console.warn(`Failed to fetch ${url}`, e);
            }
        }

        this.render(results);
    }

    render(results) {
        this.container.innerHTML = '';
        if (results.length === 0) {
            this.container.innerHTML = 'No secrets or flags found in external JS files.';
            return;
        }

        results.forEach(res => {
            const card = document.createElement('div');
            card.className = 'card';
            card.innerHTML = `
                <h3>${res.url.split('/').pop()}</h3>
                <small style="word-break:break-all">${res.url}</small>
            `;

            const ul = document.createElement('ul');
            [...res.flags, ...res.secrets].forEach(item => {
                const li = document.createElement('li');
                li.innerHTML = `<span style="color:var(--danger)">[${item.type}]</span> ${item.value}`;
                ul.appendChild(li);
            });
            card.appendChild(ul);
            this.container.appendChild(card);
        });
    }
}
