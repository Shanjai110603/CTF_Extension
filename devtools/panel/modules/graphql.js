// GraphQL Inspector Module

export class GraphQLInspector {
    constructor(container) {
        this.container = container;
        this.endpoint = null;
    }

    detect(url, body) {
        if (this.endpoint) return; // Already found

        if (url.includes('/graphql') || (body && body.includes('query')) || (body && body.includes('mutation'))) {
            this.endpoint = url;
            this.renderDetected();
        }
    }

    renderDetected() {
        this.container.innerHTML = '';
        const div = document.createElement('div');
        div.className = 'card';
        div.innerHTML = `
            <div class="graphql-detected">GraphQL Endpoint Detected!</div>
            <p>Target: <code>${this.endpoint}</code></p>
            <button id="gql-introspect-btn" class="primary-btn">Run Introspection Query</button>
            <div id="gql-results" style="margin-top:10px; max-height: 200px; overflow: auto; background: #000; padding: 10px; border-radius: 4px; display: none;"></div>
        `;
        this.container.appendChild(div);

        div.querySelector('#gql-introspect-btn').onclick = () => this.runIntrospection();
    }

    runIntrospection() {
        const query = `
            query IntrospectionQuery {
              __schema {
                types {
                  name
                  kind
                  fields {
                    name
                  }
                }
              }
            }
        `;

        const code = `
            fetch("${this.endpoint}", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ query: \`${query}\` })
            })
            .then(r => r.json())
            .then(d => d)
            .catch(e => ({ error: e.toString() }));
        `;

        chrome.devtools.inspectedWindow.eval(code, (result, isException) => {
            const resultBox = this.container.querySelector('#gql-results');
            resultBox.style.display = 'block';

            if (isException || result.error) {
                resultBox.textContent = "Error: " + (isException ? isException.value : result.error);
            } else {
                resultBox.textContent = JSON.stringify(result, null, 2);
            }
        });
    }
}
