// Form & Input Analyzer
import { searchForFlags } from '../../../utils/patterns.js';

export class FormAnalyzer {
    constructor(resultsContainer) {
        this.container = resultsContainer;
    }

    analyze(domHTML) {
        this.container.innerHTML = '';
        const parser = new DOMParser();
        const doc = parser.parseFromString(domHTML, 'text/html');

        const forms = doc.querySelectorAll('form');
        const inputs = doc.querySelectorAll('input, textarea, select, button');

        if (forms.length === 0 && inputs.length === 0) {
            this.container.innerHTML = 'No forms or input fields were found on this page.';
            return;
        }

        // 1. Scan Forms
        if (forms.length > 0) {
            const formSection = document.createElement('div');
            formSection.innerHTML = `<h3>Forms Found (${forms.length})</h3><p><small>Forms are where you submit data. Check where they send data (Action) and how (Method).</small></p>`;

            forms.forEach((form, idx) => {
                const card = document.createElement('div');
                card.className = 'card';
                card.innerHTML = `
                    <strong>Form #${idx + 1}</strong><br>
                    Sends to: <code>${form.action || '(stays on page)'}</code><br>
                    Method: <code>${form.method || 'GET'}</code>
                `;

                // List inputs in this form
                const formInputs = form.querySelectorAll('input, select, textarea');
                if (formInputs.length > 0) {
                    const ul = document.createElement('ul');
                    formInputs.forEach(inp => {
                        ul.appendChild(this.createInputLi(inp));
                    });
                    card.appendChild(ul);
                }
                formSection.appendChild(card);
            });
            this.container.appendChild(formSection);
        }

        // 2. Scan Loose Inputs (not in forms)
        const looseInputs = Array.from(inputs).filter(inp => !inp.closest('form'));
        if (looseInputs.length > 0) {
            const inputSection = document.createElement('div');
            inputSection.innerHTML = `<h3>Loose Inputs (${looseInputs.length})</h3>`;
            const ul = document.createElement('ul');
            looseInputs.forEach(inp => {
                ul.appendChild(this.createInputLi(inp));
            });
            inputSection.appendChild(ul);
            this.container.appendChild(inputSection);
        }
    }

    createInputLi(inp) {
        const li = document.createElement('li');
        const type = inp.getAttribute('type') || inp.tagName.toLowerCase();
        const name = inp.name || inp.id || '(no name)';
        const val = inp.value ? `Value: "${inp.value}"` : '';

        let extra = '';
        if (type === 'hidden') {
            extra = ' <span style="color:var(--warning)">[HIDDEN]</span>';
        }

        li.innerHTML = `<code>${name}</code> (${type}) ${val} ${extra}`;
        return li;
    }
}
