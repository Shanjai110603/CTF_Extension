// Tech Fingerprinter Module
// Passively identifies technologies based on headers, cookies, and DOM.

export class TechFingerprinter {
    constructor(displayContainer) {
        this.container = displayContainer;
        this.technologies = new Set();
        this.techMap = {
            headers: {
                'server': {
                    'apache': 'Apache',
                    'nginx': 'Nginx',
                    'cloudflare': 'Cloudflare',
                    'express': 'Express.js',
                    'flask': 'Python/Flask',
                    'gunicorn': 'Python/Gunicorn',
                    'microsoft-iis': 'IIS'
                },
                'x-powered-by': {
                    'php': 'PHP',
                    'express': 'Express.js',
                    'next.js': 'Next.js',
                    'asp.net': 'ASP.NET',
                    'laravel': 'Laravel'
                },
                'via': {
                    'varnish': 'Varnish',
                    'squid': 'Squid Proxy'
                }
            },
            cookies: {
                'PHPSESSID': 'PHP',
                'JSESSIONID': 'Java',
                'connect.sid': 'Node.js/Express',
                'csrftoken': 'Django (likely)',
                '_passenger_route': 'Phusion Passenger',
                'rack.session': 'Ruby on Rails',
                'laravel_session': 'Laravel'
            }
        };
    }

    analyzeRequest(request) {
        let foundNew = false;

        // 1. Analyze Headers
        request.response.headers.forEach(h => {
            const name = h.name.toLowerCase();
            const value = h.value.toLowerCase();

            if (this.techMap.headers[name]) {
                for (const [key, label] of Object.entries(this.techMap.headers[name])) {
                    if (value.includes(key) && !this.technologies.has(label)) {
                        this.technologies.add(label);
                        foundNew = true;
                    }
                }
            }
        });

        // 2. Analyze Cookies
        if (request.response.cookies) {
            request.response.cookies.forEach(c => {
                if (this.techMap.cookies[c.name] && !this.technologies.has(this.techMap.cookies[c.name])) {
                    this.technologies.add(this.techMap.cookies[c.name]);
                    foundNew = true;
                }
            });
        }

        if (foundNew) this.render();
    }

    analyzeDOM(domString) {
        // Meta Generators
        const patterns = [
            { regex: /<meta name="generator" content="WordPress/i, label: 'WordPress' },
            { regex: /<meta name="generator" content="Joomla/i, label: 'Joomla' },
            { regex: /<meta name="generator" content="Drupal/i, label: 'Drupal' },
            { regex: /react-root/i, label: 'React' },
            { regex: /ng-version/i, label: 'Angular' },
            { regex: /vue-server-renderer/i, label: 'Vue.js' }
        ];

        let foundNew = false;
        patterns.forEach(p => {
            if (p.regex.test(domString) && !this.technologies.has(p.label)) {
                this.technologies.add(p.label);
                foundNew = true;
            }
        });

        if (foundNew) this.render();
    }

    render() {
        if (this.technologies.size === 0) {
            this.container.innerHTML = '<span class="text-muted">Analyzing...</span>';
            return;
        }

        this.container.innerHTML = '';
        this.technologies.forEach(tech => {
            const badge = document.createElement('span');
            badge.className = 'tech-badge';
            badge.textContent = tech;
            this.container.appendChild(badge);
        });
    }
}
