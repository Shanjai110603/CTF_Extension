import { searchForFlags } from '../utils/patterns.js';

// Tabs
document.querySelectorAll('.tab-btn').forEach(btn => {
    btn.addEventListener('click', () => {
        document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
        document.querySelectorAll('.tab-content').forEach(c => c.classList.remove('active'));
        btn.classList.add('active');
        document.getElementById(btn.dataset.tab).classList.add('active');
    });
});

// Decoder
const input = document.getElementById('decoder-input');
const output = document.getElementById('decoder-output');

document.querySelectorAll('.decode-btn').forEach(btn => {
    btn.addEventListener('click', (e) => {
        const type = e.target.dataset.type;
        const val = input.value;
        try {
            if (type === 'base64') output.value = atob(val);
            if (type === 'hex') output.value = val.match(/.{1,2}/g).map(byte => String.fromCharCode(parseInt(byte, 16))).join('');
            if (type === 'url') output.value = decodeURIComponent(val);
            if (type === 'rot13') output.value = val.replace(/[a-zA-Z]/g, c => String.fromCharCode((c <= "Z" ? 90 : 122) >= (c = c.charCodeAt(0) + 13) ? c : c - 26));
        } catch (err) {
            output.value = "Error: " + err.message;
        }
    });
});

// Quick Scan
document.getElementById('scan-btn').addEventListener('click', async () => {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });

    // Inject script if needed (re-inject pattern is safer for popups)
    // But we'll try messaging first since content script is declared in manifest

    document.getElementById('scan-status').textContent = 'Scanning...';

    try {
        chrome.tabs.sendMessage(tab.id, { action: 'SCAN_PAGE' }, (response) => {
            if (chrome.runtime.lastError) {
                document.getElementById('scan-status').textContent = 'Error: Refresh page and try again.';
                return;
            }

            if (response && response.status === 'success') {
                const dom = response.data.dom;

                // Find flags
                const flags = searchForFlags(dom.fullHTML);

                document.getElementById('scan-status').textContent = 'Done!';
                document.getElementById('count-flags').textContent = flags.length;
                document.getElementById('count-hidden').textContent = dom.hiddenElements.length;
                document.getElementById('count-scripts').textContent = dom.scripts.length;

                // Show flags preview
                const flagsDiv = document.getElementById('flags-preview');
                flagsDiv.innerHTML = '';
                if (flags.length > 0) {
                    flags.forEach(f => {
                        const div = document.createElement('div');
                        div.textContent = f.value;
                        div.style.color = '#2ea043';
                        div.style.marginTop = '4px';
                        flagsDiv.appendChild(div);
                    });
                } else {
                    flagsDiv.textContent = 'No flags found.';
                }

            } else {
                document.getElementById('scan-status').textContent = 'Scan failed.';
            }
        });
    } catch (e) {
        document.getElementById('scan-status').textContent = 'Connection error.';
    }
});
