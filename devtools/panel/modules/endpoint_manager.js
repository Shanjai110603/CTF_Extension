// Endpoint Manager Module

export class EndpointManager {
    constructor(listContainer) {
        this.container = listContainer;
        this.endpoints = new Set();
    }

    add(url, source = 'Network') {
        if (!url || url.startsWith('data:') || url.startsWith('blob:')) return;

        // Normalize URL to avoid duplicates (remove query params for grouping, potentially)
        // For now, keeping full URL but maybe stripping distinct params could be better professional feature.
        // Let's just dedup exact matches.

        if (this.endpoints.has(url)) return;

        this.endpoints.add(url);
        this.renderItem(url, source);
    }

    renderItem(url, source) {
        const div = document.createElement('div');
        div.className = 'endpoint-item';

        const methodBadge = document.createElement('span');
        methodBadge.className = `badge badge-${source.toLowerCase()}`;
        methodBadge.textContent = source;

        const urlText = document.createElement('span');
        urlText.className = 'url-text';
        urlText.textContent = url;
        urlText.title = url;

        div.appendChild(methodBadge);
        div.appendChild(urlText);

        // Copy Button
        const copyBtn = document.createElement('button');
        copyBtn.textContent = 'Copy';
        copyBtn.className = 'mini-btn';
        copyBtn.onclick = () => {
            navigator.clipboard.writeText(url);
            copyBtn.textContent = 'Copied';
            setTimeout(() => copyBtn.textContent = 'Copy', 1000);
        };
        div.appendChild(copyBtn);

        this.container.appendChild(div);
    }

    clear() {
        this.endpoints.clear();
        this.container.innerHTML = '';
    }
}
