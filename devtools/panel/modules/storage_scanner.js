// Storage Scanner Module

export class StorageScanner {
    constructor() {
        this.lsContainer = document.getElementById('local-storage-results');
        this.ssContainer = document.getElementById('session-storage-results');
        // The previous constructor initialized properties that are no longer used by the new display method.
        // The new display method directly accesses elements and does not use renderTable/renderCookies.
        // Keeping the constructor empty or removing it if it only contained these initializations.
    }

    display(data) {
        // LocalStorage
        const lsContainer = document.getElementById('local-storage-results');
        lsContainer.innerHTML = '';
        if (Object.keys(data.localStorage).length === 0) {
            lsContainer.innerHTML = '<div class="empty-state">Empty</div>';
        } else {
            const ul = document.createElement('ul');
            for (const [key, val] of Object.entries(data.localStorage)) {
                const li = document.createElement('li');
                li.innerHTML = `<strong>${key}</strong>: <span class="break-all">${val}</span>`;

                // JWT Check
                this.checkJWT(val, li);
                ul.appendChild(li);
            }
            lsContainer.appendChild(ul);
        }

        // SessionStorage
        const ssContainer = document.getElementById('session-storage-results');
        ssContainer.innerHTML = '';
        if (Object.keys(data.sessionStorage).length === 0) {
            ssContainer.innerHTML = '<div class="empty-state">Empty</div>';
        } else {
            const ul = document.createElement('ul');
            for (const [key, val] of Object.entries(data.sessionStorage)) {
                const li = document.createElement('li');
                li.innerHTML = `<strong>${key}</strong>: <span class="break-all">${val}</span>`;
                this.checkJWT(val, li);
                ul.appendChild(li);
            }
            ssContainer.appendChild(ul);
        }

        // Cookies
        const cContainer = document.getElementById('cookies-results');
        cContainer.innerHTML = '';

        // We need to parse document.cookie string OR use chrome.cookies API if available.
        // content_script returns document.cookie string "key=val; key2=val2"
        // This misses HttpOnly cookies. 
        // Better: Use chrome.cookies in the panel since we have host permissions!

        chrome.devtools.inspectedWindow.eval('window.location.href', (url) => {
            chrome.cookies.getAll({ url: url }, (cookies) => {
                if (!cookies || cookies.length === 0) {
                    cContainer.innerHTML = '<div class="empty-state">No Cookies</div>';
                    return;
                }
                const ul = document.createElement('ul');
                cookies.forEach(c => {
                    const li = document.createElement('li');
                    let flags = '';
                    if (c.httpOnly) flags += ' <span style="color:orange" title="HttpOnly">HO</span>';
                    if (c.secure) flags += ' <span style="color:green" title="Secure">S</span>';
                    if (c.sameSite) flags += ` <span style="color:lightblue" title="SameSite">${c.sameSite}</span>`;

                    li.innerHTML = `<strong>${c.name}</strong>: <span class="break-all">${c.value}</span> ${flags}`;
                    this.checkJWT(c.value, li);
                    ul.appendChild(li);
                });
                cContainer.appendChild(ul);
            });
        });
    }

    checkJWT(value, containerElement) {
        // Simple JWT Regex: header.payload.signature
        if (/^[A-Za-z0-9-_=]+\.[A-Za-z0-9-_=]+\.?[A-Za-z0-9-_.+/=]*$/.test(value)) {
            try {
                const parts = value.split('.');
                if (parts.length === 3) { // JWTs typically have 3 parts: header.payload.signature
                    const header = JSON.parse(atob(parts[0].replace(/-/g, '+').replace(/_/g, '/')));
                    const payload = JSON.parse(atob(parts[1].replace(/-/g, '+').replace(/_/g, '/')));

                    const jwtDiv = document.createElement('div');
                    jwtDiv.className = 'jwt-decoded';
                    jwtDiv.style.marginTop = '4px';
                    jwtDiv.style.padding = '4px';
                    jwtDiv.style.background = 'var(--bg-secondary)';
                    jwtDiv.style.borderLeft = '2px solid var(--accent)';
                    jwtDiv.innerHTML = `<strong>JWT Decoded:</strong><br>
                        <small style="color:var(--text-secondary)">Header:</small> <pre style="margin:0; font-size:10px">${JSON.stringify(header, null, 2)}</pre>
                        <small style="color:var(--text-secondary)">Payload:</small> <pre style="margin:0; font-size:10px">${JSON.stringify(payload, null, 2)}</pre>`;

                    // JWT Security Check
                    if (header.alg && header.alg.toLowerCase() === 'none') {
                        jwtDiv.innerHTML += `<div style="color: red; font-weight: bold; margin-top: 5px;">⚠️ CRITICAL: JWT Algorithm is 'none'! Token can be forged.</div>`;
                    } else if (header.alg && header.alg.toUpperCase() === 'HS256') {
                        jwtDiv.innerHTML += `<div style="color: orange; margin-top: 5px;">⚠️ HS256 detected. Check for weak secret key.</div>`;
                    }

                    containerElement.appendChild(jwtDiv);
                }
            } catch (e) {
                // Not a valid JWT or parse error
            }
        }
    }
}
