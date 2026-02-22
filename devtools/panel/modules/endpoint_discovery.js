// Endpoint Discovery Module

export class EndpointDiscovery {
    constructor(resultsContainer) {
        this.container = resultsContainer;
        this.commonPaths = [
            '/robots.txt',
            '/.env',
            '/.git/HEAD',
            '/sitemap.xml',
            '/flag',
            '/flag.txt',
            '/admin',
            '/backup',
            '/debug',
            '/source',
            '/console',
            '/phpinfo.php'
        ];
    }

    async scan(baseUrl) {
        this.container.innerHTML = 'Looking for common hidden files (like robots.txt, backups)... please wait.';
        const results = [];

        // Remove trailing slash
        baseUrl = baseUrl.replace(/\/$/, '');

        const checks = this.commonPaths.map(async path => {
            const url = baseUrl + path;
            try {
                const response = await fetch(url, { method: 'HEAD', cache: 'no-cache' });
                if (response.status === 200) {
                    results.push({ url, status: 200, found: true });
                } else if (response.status !== 404) {
                    results.push({ url, status: response.status, found: false });
                }
            } catch (e) {
                // Ignore network errors or CORS failures
            }
        });

        await Promise.all(checks);
        this.render(results);
    }

    render(results) {
        this.container.innerHTML = '';
        if (results.length === 0) {
            this.container.innerHTML = 'No common secret files were found.';
            return;
        }

        const ul = document.createElement('ul');
        results.forEach(res => {
            const li = document.createElement('li');
            let statusText = res.status;
            if (res.status === 200) statusText = 'Found! (200)';
            else if (res.status === 403) statusText = 'Forbidden (403)';
            else if (res.status === 404) statusText = 'Not Found (404)';

            li.innerHTML = `<span class="${res.found ? 'found' : 'status-' + res.status}">[${statusText}]</span> <a href="${res.url}" target="_blank">${res.url.split('/').pop()}</a>`;
            if (res.found) li.style.fontWeight = 'bold';
            ul.appendChild(li);
        });
        this.container.appendChild(ul);
    }
}
