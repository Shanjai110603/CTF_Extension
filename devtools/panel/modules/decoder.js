// Decoder Module

export class Decoder {
    constructor() {
        this.input = document.getElementById('decoder-input');
        this.output = document.querySelector('#decoder-output');

        document.querySelectorAll('.decode-btn').forEach(btn => {
            btn.addEventListener('click', async () => {
                const input = this.input.value;
                const type = btn.dataset.type;

                if (['md5', 'sha1', 'sha256'].includes(type)) {
                    try {
                        this.output.value = await this.decode(input, type);
                    } catch (e) {
                        this.output.value = "Error hashing: " + e;
                    }
                } else {
                    this.output.value = this.decode(input, type);
                }
            });
        });
    }

    bindEvents() {
        // This method is no longer needed as event binding is moved to the constructor
    }

    async decode(input, type) {
        const val = input; // Changed from this.input.value to input parameter
        let res = '';

        try {
            switch (type) {
                case 'base64':
                    res = atob(val);
                    break;
                case 'hex':
                    res = val.match(/.{1,2}/g).map(byte => String.fromCharCode(parseInt(byte, 16))).join('');
                    break;
                case 'url':
                    res = decodeURIComponent(val);
                    break;
                case 'rot13':
                    res = this.rot13(val);
                    break;
                case 'md5':
                    res = await this.hash(val, 'MD5');
                    break;
                case 'sha1':
                    res = await this.hash(val, 'SHA-1');
                    break;
                case 'sha256':
                    res = await this.hash(val, 'SHA-256');
                    break;
                case 'auto':
                    res = this.autoDetect(val);
                    break;
                default:
                    res = 'Unknown type';
                    break;
            }
        } catch (e) {
            res = 'Error: ' + e.message;
        }

        this.output.value = res;
    }

    async hash(message, algo) {
        // Use TextEncoder and crypto.subtle
        const msgUint8 = new TextEncoder().encode(message);
        const hashBuffer = await crypto.subtle.digest(algo, msgUint8);
        const hashArray = Array.from(new Uint8Array(hashBuffer));
        const hashHex = hashArray.map(b => b.toString(16).padStart(2, '0')).join('');
        return hashHex;
    }

    rot13(str) {
        return str.replace(/[a-zA-Z]/g, function (c) {
            return String.fromCharCode((c <= "Z" ? 90 : 122) >= (c = c.charCodeAt(0) + 13) ? c : c - 26);
        });
    }

    autoDetect(val) {
        // Simple heuristics
        if (/^[A-Za-z0-9+/=]+$/.test(val)) {
            try {
                return `[Detected Base64]\n${atob(val)}`;
            } catch { }
        }
        if (/%[0-9A-Fa-f]{2}/.test(val)) {
            try {
                return `[Detected URL]\n${decodeURIComponent(val)}`;
            } catch { }
        }
        return "Could not auto-detect simple encoding.";
    }
}
