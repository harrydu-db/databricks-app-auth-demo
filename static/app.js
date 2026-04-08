// Databricks Apps Auth Demo - Frontend

const API_BASE = '';

// --- Tab Navigation ---
function switchTab(tabName) {
    document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
    document.querySelectorAll('.panel').forEach(p => p.classList.remove('active'));
    document.querySelector(`[data-tab="${tabName}"]`).classList.add('active');
    document.getElementById(`panel-${tabName}`).classList.add('active');
}

document.addEventListener('DOMContentLoaded', () => {
    document.querySelectorAll('.tab').forEach(tab => {
        tab.addEventListener('click', () => switchTab(tab.dataset.tab));
    });

    // Load all data
    loadEnvironment();
    loadHeaders();
    loadToken();
    loadSdkUser();
    loadOboUser();
    loadComparison();
});

// --- Helpers ---
function showLoading(elementId) {
    document.getElementById(elementId).innerHTML = `
        <div class="loading">
            <div class="spinner"></div>
            <div>Loading...</div>
        </div>`;
}

function showError(elementId, error) {
    document.getElementById(elementId).innerHTML = `
        <div class="empty-state">
            <div class="icon">&#9888;</div>
            <div>${error}</div>
        </div>`;
}

async function fetchApi(endpoint) {
    const res = await fetch(`${API_BASE}${endpoint}`);
    return res.json();
}

function syntaxHighlight(json) {
    if (typeof json !== 'string') {
        json = JSON.stringify(json, null, 2);
    }
    json = json.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
    return json.replace(
        /("(\\u[a-zA-Z0-9]{4}|\\[^u]|[^\\"])*"(\s*:)?|\b(true|false|null)\b|-?\d+(?:\.\d*)?(?:[eE][+\-]?\d+)?)/g,
        function (match) {
            let cls = 'json-number';
            if (/^"/.test(match)) {
                if (/:$/.test(match)) {
                    cls = 'json-key';
                    match = match.replace(/"/g, '');
                    match = `"${match}"`;
                } else {
                    cls = 'json-string';
                }
            } else if (/true|false/.test(match)) {
                cls = 'json-boolean';
            } else if (/null/.test(match)) {
                cls = 'json-null';
            }
            return `<span class="${cls}">${match}</span>`;
        }
    );
}

// --- 1. Environment ---
async function loadEnvironment() {
    showLoading('env-content');
    try {
        const data = await fetchApi('/api/environment');
        const el = document.getElementById('env-content');
        el.innerHTML = `
            <div class="data-grid">
                <div class="data-item">
                    <div class="label">Running As</div>
                    <div class="value">
                        ${data.is_databricks_app
                            ? '<span class="tag tag-deployed">Deployed Databricks App</span>'
                            : '<span class="tag tag-local">Local Development</span>'}
                    </div>
                </div>
                <div class="data-item">
                    <div class="label">App Name</div>
                    <div class="value">${data.app_name}</div>
                </div>
                <div class="data-item">
                    <div class="label">Databricks Host</div>
                    <div class="value">${data.databricks_host}</div>
                </div>
                <div class="data-item">
                    <div class="label">Server Time (UTC)</div>
                    <div class="value">${data.timestamp}</div>
                </div>
            </div>`;
        // Update header badge
        const badge = document.getElementById('env-badge');
        if (badge) {
            badge.textContent = data.is_databricks_app ? `App: ${data.app_name}` : 'Local Dev';
        }
    } catch (e) {
        showError('env-content', e.message);
    }
}

// --- 2. Headers ---
async function loadHeaders() {
    showLoading('headers-content');
    try {
        const data = await fetchApi('/api/headers');
        const el = document.getElementById('headers-content');

        const fwdHeaders = data.forwarded_headers;
        const descriptions = data.description;
        const headerKeys = Object.keys(fwdHeaders);

        if (headerKeys.length === 0) {
            el.innerHTML = `
                <div class="empty-state">
                    <div class="icon">&#128274;</div>
                    <div>No X-Forwarded-* headers detected.<br>
                    These headers are only injected when running as a deployed Databricks App.</div>
                </div>
                <div class="note">
                    <strong>Tip:</strong> Deploy this app to a Databricks workspace to see the full set of
                    identity headers that the platform proxy injects for each authenticated user.
                </div>`;
            return;
        }

        let tableRows = headerKeys.map(key => {
            const desc = descriptions[key] || '';
            return `<tr>
                <td class="header-name">${key}</td>
                <td class="header-value">${fwdHeaders[key]}</td>
                <td class="header-desc">${desc}</td>
            </tr>`;
        }).join('');

        el.innerHTML = `
            <table class="headers-table">
                <thead>
                    <tr>
                        <th>Header</th>
                        <th>Value</th>
                        <th>Description</th>
                    </tr>
                </thead>
                <tbody>${tableRows}</tbody>
            </table>`;

        // Also show raw headers in JSON tab
        const rawEl = document.getElementById('headers-raw');
        if (rawEl) {
            rawEl.innerHTML = syntaxHighlight(data.all_headers);
        }
    } catch (e) {
        showError('headers-content', e.message);
    }
}

// --- 3. Token ---
async function loadToken() {
    showLoading('token-content');
    try {
        const data = await fetchApi('/api/token');
        const el = document.getElementById('token-content');

        if (!data.available) {
            el.innerHTML = `
                <div class="empty-state">
                    <div class="icon">&#128273;</div>
                    <div>${data.message}</div>
                </div>`;
            return;
        }

        el.innerHTML = `
            <p style="margin-bottom:12px; font-size:13px; color:var(--db-text-secondary)">
                ${data.message}
            </p>
            <div class="json-viewer">${syntaxHighlight(data.claims)}</div>`;
    } catch (e) {
        showError('token-content', e.message);
    }
}

// --- 4. SDK User (Service Principal) ---
async function loadSdkUser() {
    showLoading('sdk-content');
    try {
        const data = await fetchApi('/api/sdk-user');
        const el = document.getElementById('sdk-content');

        if (!data.success) {
            el.innerHTML = `
                <div class="empty-state">
                    <div class="icon">&#9888;</div>
                    <div>Error: ${data.error}</div>
                </div>
                <div class="json-viewer">${syntaxHighlight(data)}</div>`;
            return;
        }

        const identity = data.identity;
        el.innerHTML = `
            <div class="data-grid">
                <div class="data-item">
                    <div class="label">Identity Type</div>
                    <div class="value">
                        <span class="tag tag-sp">${identity.identity_type}</span>
                    </div>
                </div>
                <div class="data-item">
                    <div class="label">Username</div>
                    <div class="value">${identity.user_name || 'N/A'}</div>
                </div>
                <div class="data-item">
                    <div class="label">Display Name</div>
                    <div class="value">${identity.display_name || 'N/A'}</div>
                </div>
                <div class="data-item">
                    <div class="label">ID</div>
                    <div class="value">${identity.id || 'N/A'}</div>
                </div>
            </div>
            ${identity.groups ? `
                <div style="margin-top:16px">
                    <div style="font-size:13px;font-weight:600;margin-bottom:8px">Groups</div>
                    <div>${identity.groups.map(g => `<span class="tag" style="margin:2px">${g}</span>`).join(' ')}</div>
                </div>` : ''}
            ${identity.entitlements ? `
                <div style="margin-top:12px">
                    <div style="font-size:13px;font-weight:600;margin-bottom:8px">Entitlements</div>
                    <div>${identity.entitlements.map(e => `<span class="tag" style="margin:2px">${e}</span>`).join(' ')}</div>
                </div>` : ''}
            <div class="note" style="margin-top:16px">${data.note}</div>
            <details style="margin-top:12px">
                <summary style="cursor:pointer;font-size:13px;color:var(--db-text-secondary)">Raw JSON Response</summary>
                <div class="json-viewer" style="margin-top:8px">${syntaxHighlight(data)}</div>
            </details>`;
    } catch (e) {
        showError('sdk-content', e.message);
    }
}

// --- 5. OBO User ---
async function loadOboUser() {
    showLoading('obo-content');
    try {
        const data = await fetchApi('/api/obo-user');
        const el = document.getElementById('obo-content');

        if (!data.success) {
            el.innerHTML = `
                <div class="empty-state">
                    <div class="icon">${data.available === false ? '&#128274;' : '&#9888;'}</div>
                    <div>${data.message || data.error}</div>
                </div>`;
            if (data.available === false) {
                el.innerHTML += `
                    <div class="note">
                        <strong>How OBO works:</strong> When deployed, Databricks Apps proxy forwards the
                        logged-in user's OAuth token via the <code>X-Forwarded-Access-Token</code> header.
                        Your app can use this token to make API calls as that user.
                    </div>`;
            }
            return;
        }

        const identity = data.identity;
        el.innerHTML = `
            <div class="data-grid">
                <div class="data-item">
                    <div class="label">Identity Type</div>
                    <div class="value">
                        <span class="tag tag-obo">${identity.identity_type}</span>
                    </div>
                </div>
                <div class="data-item">
                    <div class="label">Username</div>
                    <div class="value">${identity.user_name || 'N/A'}</div>
                </div>
                <div class="data-item">
                    <div class="label">Display Name</div>
                    <div class="value">${identity.display_name || 'N/A'}</div>
                </div>
                <div class="data-item">
                    <div class="label">ID</div>
                    <div class="value">${identity.id || 'N/A'}</div>
                </div>
            </div>
            ${identity.groups ? `
                <div style="margin-top:16px">
                    <div style="font-size:13px;font-weight:600;margin-bottom:8px">Groups</div>
                    <div>${identity.groups.map(g => `<span class="tag" style="margin:2px">${g}</span>`).join(' ')}</div>
                </div>` : ''}
            <div class="note" style="margin-top:16px">${data.note}</div>
            <details style="margin-top:12px">
                <summary style="cursor:pointer;font-size:13px;color:var(--db-text-secondary)">Raw JSON Response</summary>
                <div class="json-viewer" style="margin-top:8px">${syntaxHighlight(data)}</div>
            </details>`;
    } catch (e) {
        showError('obo-content', e.message);
    }
}

// --- 6. Comparison ---
async function loadComparison() {
    showLoading('comparison-content');
    try {
        const data = await fetchApi('/api/auth-comparison');
        const el = document.getElementById('comparison-content');

        const sp = data.service_principal;
        const obo = data.on_behalf_of_user;
        const explain = data.explanation;

        el.innerHTML = `
            <div class="comparison">
                <div class="comparison-card sp">
                    <div class="card-header">
                        <h3><span class="tag tag-sp">Service Principal</span> Identity</h3>
                    </div>
                    <div class="card-body">
                        ${sp.error
                            ? `<div class="empty-state">${sp.error}</div>`
                            : `<div class="data-item" style="margin-bottom:8px">
                                <div class="label">Username</div>
                                <div class="value">${sp.user_name || 'N/A'}</div>
                               </div>
                               <div class="data-item" style="margin-bottom:8px">
                                <div class="label">Display Name</div>
                                <div class="value">${sp.display_name || 'N/A'}</div>
                               </div>
                               <div class="data-item">
                                <div class="label">Type</div>
                                <div class="value">${sp.identity_type}</div>
                               </div>`}
                        <p style="margin-top:12px;font-size:12px;color:var(--db-text-secondary)">${explain.service_principal}</p>
                    </div>
                </div>
                <div class="comparison-card obo">
                    <div class="card-header">
                        <h3><span class="tag tag-obo">On-Behalf-Of</span> User Identity</h3>
                    </div>
                    <div class="card-body">
                        ${obo.error
                            ? `<div class="empty-state">${obo.error}</div>`
                            : obo.unavailable
                                ? `<div class="empty-state">${obo.unavailable}</div>`
                                : `<div class="data-item" style="margin-bottom:8px">
                                    <div class="label">Username</div>
                                    <div class="value">${obo.user_name || 'N/A'}</div>
                                   </div>
                                   <div class="data-item" style="margin-bottom:8px">
                                    <div class="label">Display Name</div>
                                    <div class="value">${obo.display_name || 'N/A'}</div>
                                   </div>
                                   <div class="data-item">
                                    <div class="label">Type</div>
                                    <div class="value">${obo.identity_type}</div>
                                   </div>`}
                        <p style="margin-top:12px;font-size:12px;color:var(--db-text-secondary)">${explain.on_behalf_of_user}</p>
                    </div>
                </div>
            </div>`;
    } catch (e) {
        showError('comparison-content', e.message);
    }
}

// Expose refresh functions
window.refreshAll = () => {
    loadEnvironment();
    loadHeaders();
    loadToken();
    loadSdkUser();
    loadOboUser();
    loadComparison();
};
