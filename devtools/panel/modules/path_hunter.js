// Path Hunter Module — Phase 9: Concurrency Engine + Recursive Dig
// Uses a WorkerQueue to limit concurrent requests (like gobuster/ffuf).

export class PathHunter {
    constructor(resultsContainer) {
        this.container = resultsContainer;
        this.found = 0;
        this.scanned = 0;

        this.commonPaths = [
            '/robots.txt', '/sitemap.xml', '/.git/HEAD', '/.git/config',
            '/.env', '/.env.local', '/.env.backup', '/.DS_Store',
            '/backup.zip', '/backup.tar.gz', '/backup.sql', '/db.sql',
            '/admin', '/admin/', '/administrator/', '/login', '/dashboard',
            '/config.php', '/config.php.bak', '/config.json', '/config.yml',
            '/composer.json', '/package.json', '/README.md', '/CHANGELOG.md',
            '/flag', '/flag.txt', '/secret', '/secret.txt',
            '/api', '/api/v1/', '/api/v2/', '/swagger.json', '/openapi.json',
            '/.htaccess', '/web.config', '/server.xml'
        ];

        // Paths to recursively dig into if a parent is found
        this.childPaths = {
            '/admin': ['/admin/users', '/admin/config', '/admin/login', '/admin/debug'],
            '/api': ['/api/users', '/api/admin', '/api/flag', '/api/secret'],
            '/api/v1/': ['/api/v1/users', '/api/v1/admin', '/api/v1/flag'],
            '/.git': ['/.git/FETCH_HEAD', '/.git/packed-refs', '/.git/refs/heads/master'],
        };
    }

    /**
     * WorkerQueue: Runs `tasks` with at most `concurrency` running at a time.
     * This is the state-of-the-art replacement for `Promise.all`.
     */
    async runQueue(tasks, concurrency = 5) {
        const results = [];
        let idx = 0;
        const workers = Array.from({ length: concurrency }, async () => {
            while (idx < tasks.length) {
                const task = tasks[idx++];
                results.push(await task());
            }
        });
        await Promise.all(workers);
        return results;
    }

    async scan(origin, detectedTechs = new Set()) {
        this.container.innerHTML = '<div class="scanning">⚡ Smart Hunting with Concurrency Engine...</div>';
        this.found = 0;

        let targets = [...this.commonPaths];

        // Context-Aware Additions based on detected tech stack
        if (detectedTechs.has('PHP')) {
            targets.push('/info.php', '/phpinfo.php', '/db.php', '/db_config.php');
        }
        if (detectedTechs.has('WordPress')) {
            targets.push('/wp-config.php', '/wp-admin/', '/xmlrpc.php', '/wp-json/');
        }
        if (detectedTechs.has('Node.js/Express') || detectedTechs.has('Express.js') || detectedTechs.has('Next.js')) {
            targets.push('/package.json', '/package-lock.json', '/server.js', '/.next/');
        }
        if (detectedTechs.has('Python/Flask') || detectedTechs.has('Python/Django') || detectedTechs.has('Python/Gunicorn')) {
            targets.push('/manage.py', '/requirements.txt', '/settings.py', '/wsgi.py');
        }
        if (detectedTechs.has('Ruby on Rails')) {
            targets.push('/Gemfile', '/config/database.yml', '/db/schema.rb');
        }
        if (detectedTechs.has('Java')) {
            targets.push('/WEB-INF/web.xml', '/actuator', '/actuator/env', '/actuator/heapdump');
        }
        if (detectedTechs.has('IIS')) {
            targets.push('/web.config', '/Global.asax', '/App_Data/');
        }
        if (detectedTechs.has('Varnish') || detectedTechs.has('Nginx') || detectedTechs.has('Apache')) {
            targets.push('/nginx.conf', '/apache2.conf', '/access.log', '/error.log');
        }

        // Always scan for Git (high value target)
        targets.push('/.git/config', '/.git/HEAD', '/.git/COMMIT_EDITMSG');

        // Deduplicate 
        targets = [...new Set(targets)];

        const scanPath = async (path) => {
            try {
                const url = `${origin}${path}`;
                const response = await fetch(url, { method: 'HEAD', cache: 'no-store', redirect: 'manual' });
                if (response.status === 200 || response.status === 403) {
                    this.reportFound(url, response.status);
                    this.found++;
                    // Recursive Dig: if this base path has known children, queue them
                    const children = this.childPaths[path];
                    if (children && response.status === 200) {
                        const childTasks = children.map(child => () => scanPath(child));
                        await this.runQueue(childTasks, 3);
                    }
                }
            } catch (e) { /* ignore */ }
        };

        // Run all scans through the queue (max 5 concurrent)
        const tasks = targets.map(path => () => scanPath(path));
        await this.runQueue(tasks, 5);

        // Remove "scanning" message
        const scanning = this.container.querySelector('.scanning');
        if (scanning) scanning.remove();

        if (this.found === 0) {
            const div = document.createElement('div');
            div.className = 'empty-state';
            div.textContent = 'No sensitive files found.';
            this.container.appendChild(div);
        }
    }

    reportFound(url, status) {
        const div = document.createElement('div');
        div.className = 'path-item';
        div.innerHTML = `
            <span class="status-badge ${status === 200 ? 'status-200' : 'status-403'}">${status}</span>
            <a href="${url}" target="_blank" class="url-link">${getUrlPath(url)}</a>
        `;
        this.container.appendChild(div);
    }
}

function getUrlPath(urlStr) {
    try { return new URL(urlStr).pathname; } catch (e) { return urlStr; }
}
