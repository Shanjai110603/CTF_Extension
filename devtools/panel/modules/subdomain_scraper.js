// Subdomain Scraper Module
// Scans DOM and Scripts for subdomains

export class SubdomainScraper {
    constructor(container) {
        this.container = container;
        this.subdomains = new Set();
    }

    scan(content, mainDomain) {
        if (!mainDomain) return;

        // Escape dots for regex
        const domainRegex = new RegExp(`[a-zA-Z0-9-]+\\.${mainDomain.replace(/\./g, '\\.')}`, 'gi');

        const matches = content.match(domainRegex);
        if (matches) {
            let newFound = false;
            matches.forEach(sub => {
                if (!this.subdomains.has(sub)) {
                    this.subdomains.add(sub);
                    newFound = true;
                }
            });

            if (newFound) this.render();
        }
    }

    render() {
        if (this.subdomains.size === 0) return;

        this.container.innerHTML = '<h4>Subdomains Found</h4>';
        this.subdomains.forEach(sub => {
            const div = document.createElement('div');
            div.className = 'subdomain-item';
            div.textContent = sub;
            this.container.appendChild(div);
        });
    }
}
