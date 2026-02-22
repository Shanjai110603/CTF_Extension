// DOM Analyzer Module — Phase 9: Source Map Hunter + Bug Fixes
import { searchForFlags, PATTERNS } from '../../../utils/patterns.js';
import { isHighEntropy } from '../../../utils/entropy.js';

export class DOMAnalyzer {
    constructor(resultsContainer, flagsContainer) {
        this.results = resultsContainer;
        this.flagsList = flagsContainer;
    }

    // --- Entropy-Based Secret Finder ---
    findSecrets(html) {
        const candidates = html.match(/[A-Za-z0-9+/=_\-]{20,}/g) || [];
        const secrets = new Set();
        candidates.forEach(cand => {
            if (isHighEntropy(cand, 4.3)) {
                secrets.add(cand);
            }
        });
        return Array.from(secrets).slice(0, 15);
    }

    // --- Source Map Hunter (Phase 9) ---
    // Source maps expose original source code. A common CTF goldmine.
    findSourceMaps(scripts) {
        const mapUrls = [];
        scripts.forEach(src => {
            if (src && (src.endsWith('.js') || src.includes('.js?'))) {
                mapUrls.push(src + '.map');
            }
        });
        return mapUrls;
    }

    probeSourceMaps(mapUrls) {
        if (mapUrls.length === 0) return;

        const section = document.createElement('div');
        section.innerHTML = `<h3>🗺️ Source Map Probe (${mapUrls.length} candidates)</h3>
            <p><small>Source maps expose original source code. Probing now...</small></p>`;
        this.results.appendChild(section);

        mapUrls.forEach(url => {
            fetch(url, { method: 'HEAD', cache: 'no-store' }).then(res => {
                if (res.status === 200) {
                    const div = document.createElement('div');
                    div.className = 'path-item';
                    div.innerHTML = `
                        <span class="status-badge status-200">200</span>
                        <a href="${url}" target="_blank" class="url-link">⚠️ Source map found: ${url}</a>
                    `;
                    section.appendChild(div);
                }
            }).catch(() => { });
        });
    }

    analyze(data) {
        this.results.innerHTML = '';
        this.flagsList.innerHTML = '';

        const { dom } = data;
        if (!dom) {
            this.results.textContent = 'No DOM data received.';
            return;
        }

        // --- 1. High Entropy Secrets ---
        const secrets = this.findSecrets(dom.fullHTML || '');
        if (secrets.length > 0) {
            const section = document.createElement('div');
            section.innerHTML = `<h3>🔑 High Entropy Strings (${secrets.length} potential secrets)</h3>`;
            secrets.forEach(s => {
                const div = document.createElement('div');
                div.className = 'flag-item';
                div.style.cssText = 'border-color:#d29922; color:#d29922; background:rgba(210,153,34,0.1);';
                div.textContent = s;
                section.appendChild(div);
            });
            this.results.appendChild(section);
        }

        // --- 2. Hidden Elements ---
        if (dom.hiddenElements && dom.hiddenElements.length > 0) {
            const section = document.createElement('div');
            section.innerHTML = `<h3>👁️ Hidden Elements (${dom.hiddenElements.length})</h3>
                <p><small>Elements on the page that are not visible. May contain hints or tokens.</small></p>`;
            const list = document.createElement('ul');
            dom.hiddenElements.forEach(el => {
                const li = document.createElement('li');
                li.innerHTML = `<strong>&lt;${el.tag}&gt;</strong> <em>${el.content || ''}</em>`;
                list.appendChild(li);
            });
            section.appendChild(list);
            this.results.appendChild(section);
        } else {
            const p = document.createElement('p');
            p.textContent = 'No hidden elements found.';
            this.results.appendChild(p);
        }

        // --- 3. HTML Comments ---
        if (dom.comments && dom.comments.length > 0) {
            const section = document.createElement('div');
            section.innerHTML = `<h3>💬 HTML Comments (${dom.comments.length})</h3>`;
            const ul = document.createElement('ul');
            dom.comments.forEach(c => {
                if (c.trim().length > 0) {
                    const li = document.createElement('li');
                    li.style.fontFamily = 'monospace';
                    li.textContent = `<!-- ${c} -->`;
                    ul.appendChild(li);
                }
            });
            section.appendChild(ul);
            this.results.appendChild(section);
        }

        // --- 4. Flag Detection ---
        const flags = searchForFlags(dom.fullHTML || '');
        this.updateFlags(flags);

        // --- 5. Script Inventory ---
        if (dom.scripts && dom.scripts.length > 0) {
            const section = document.createElement('div');
            section.innerHTML = `<h3>📜 Scripts (${dom.scripts.length})</h3>`;
            const scriptList = document.createElement('ul');
            dom.scripts.forEach(src => {
                const li = document.createElement('li');
                li.style.fontFamily = 'monospace';
                li.textContent = src;
                if (/main|app|bundle|chunk|index/i.test(src)) {
                    li.style.color = 'var(--accent)';
                }
                scriptList.appendChild(li);
            });
            section.appendChild(scriptList);
            this.results.appendChild(section);

            // --- 6. Source Map Hunter (Phase 9) ---
            const mapUrls = this.findSourceMaps(dom.scripts);
            this.probeSourceMaps(mapUrls);
        }

        // --- 7. Dangerous Sink Analysis ---
        this.analyzeSinks(dom.fullHTML || '');
    }

    analyzeSinks(html) {
        const findings = [];
        if (!PATTERNS.sinks) return;
        PATTERNS.sinks.forEach(regex => {
            if (regex.test(html)) {
                findings.push(regex.source);
            }
        });

        if (findings.length > 0) {
            const section = document.createElement('div');
            section.innerHTML = `<h3>☠️ Dangerous Sinks (${findings.length})</h3>
                <p><small>DOM XSS sinks found in source code. Investigate manually.</small></p>`;
            const ul = document.createElement('ul');
            findings.forEach(f => {
                const li = document.createElement('li');
                li.style.color = 'var(--danger)';
                li.style.fontFamily = 'monospace';
                li.textContent = f;
                ul.appendChild(li);
            });
            section.appendChild(ul);
            this.results.appendChild(section);
        }
    }

    updateFlags(flags) {
        if (!flags || flags.length === 0) return;
        if (this.flagsList.querySelector('.empty-state')) {
            this.flagsList.innerHTML = '';
        }
        flags.forEach(flag => {
            const existing = Array.from(this.flagsList.children).find(c => c.textContent === flag.value);
            if (!existing) {
                const div = document.createElement('div');
                div.className = 'flag-item';
                div.textContent = flag.value;
                this.flagsList.appendChild(div);
            }
        });
    }
}
