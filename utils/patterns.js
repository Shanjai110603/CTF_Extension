export const PATTERNS = {
    // Standard CTF Formats
    flags: [
        /flag\{[^}]+\}/gi,
        /ctf\{[^}]+\}/gi,
        /pragyan\{[^}]+\}/gi,
        /picoCTF\{[^}]+\}/gi,
        /thm\{[^}]+\}/gi,
        /htb\{[^}]+\}/gi,
        /[a-zA-Z0-9_]{3,}\{[^}]+\}/g, // Generic format: something{...}
        /flag\s*[:=]\s*[a-zA-Z0-9_{}-]+/gi // Loose "flag: value"
    ],
    // Suspicious Keywords
    keywords: [
        /password/yi,
        /secret/yi,
        /admin/yi,
        /debug/yi,
        /token/yi,
        /auth/yi,
        /api_key/yi,
        /access_token/yi
    ],
    // Secrets & Keys
    secrets: [
        { name: 'Private Key', regex: /-----BEGIN [A-Z ]+ PRIVATE KEY-----/ },
        { name: 'AWS Key', regex: /AKIA[0-9A-Z]{16}/ },
        { name: 'Google API', regex: /AIza[0-9A-Za-z-_]{35}/ },
        { name: 'Generic Key', regex: /(?:api_key|access_token|secret)[a-zA-Z0-9_]*\s*[:=]\s*['"][a-zA-Z0-9_\-]{16,}['"]/yi }
    ],
    // Encodings
    base64: /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/,

    // Noise Filtering (Professional)
    noise: [
        /google-analytics\.com/i,
        /googletagmanager\.com/i,
        /facebook\.com/i,
        /doubleclick\.net/i,
        /_next\/static\//i,
        /webpack-runtime/i,
        /hot-update/i,
        /\.woff2?$/i,
        /\.png$/i,
        /\.jpg$/i,
        /\.svg$/i,
        /\.ico$/i,
        /\.css$/i // Generally noise for logic analysis
    ],

    // IDOR / Broken Access Control Candidates
    idor: [
        /(?:user|account|order|note|doc|file|invoice)[_]?id/i,
        /\buuid\b/i,
        /\bid\b/i
    ],

    // Interesting Response Keys
    interesting_keys: [
        /admin/i,
        /role/i,
        /private/i,
        /secret/i,
        /flag/i,
        /hidden/i,
        /access/i
    ],

    // XSS / Injection Candidates
    xss_params: [
        /q/i,
        /query/i,
        /search/i,
        /id/i,
        /lang/i,
        /callback/i,
        /return/i,
        /redirect/i,
        /url/i,
        /next/i,
        /file/i,
        /name/i,
        /msg/i,
        /message/i
    ],

    // Dangerous JS Sinks
    sinks: [
        /innerHTML\s*=/g,
        /outerHTML\s*=/g,
        /document\.write\s*\(/g,
        /eval\s*\(/g,
        /setTimeout\s*\(\s*['"`]/g, // setTimeout with string
        /setInterval\s*\(\s*['"`]/g,
        /dangerouslySetInnerHTML/g, // React
        /bypassSecurityTrustHtml/g // Angular
    ]
};

export function searchForFlags(text) {
    let findings = [];
    if (!text || typeof text !== 'string') return findings;

    // 1. Direct Regex Search
    findings = scanText(text);

    // 2. Recursive Base64 Search
    // Look for strings that look like Base64 (length > 20, no spaces)
    const base64Candidates = text.match(/[A-Za-z0-9+/]{20,}={0,2}/g);
    if (base64Candidates) {
        base64Candidates.forEach(cand => {
            try {
                const decoded = atob(cand);
                // If decoded text has readable characters
                if (/[\x20-\x7E]{5,}/.test(decoded)) {
                    const subFindings = scanText(decoded);
                    subFindings.forEach(f => {
                        f.value = `${f.value} (in Base64: ${cand.substring(0, 10)}...)`;
                        findings.push(f);
                    });
                }
            } catch (e) { }
        });
    }

    return findings;
}

function scanText(str) {
    const results = [];

    // Check Flags
    if (PATTERNS.flags) {
        PATTERNS.flags.forEach(regex => {
            const matches = str.match(regex);
            if (matches) {
                matches.forEach(m => results.push({ type: 'Flag', value: m }));
            }
        });
    }

    // Check Secrets
    if (PATTERNS.secrets) {
        PATTERNS.secrets.forEach(item => {
            const matches = str.match(item.regex);
            if (matches) {
                matches.forEach(m => results.push({ type: item.name, value: m }));
            }
        });
    }

    return results;
}
