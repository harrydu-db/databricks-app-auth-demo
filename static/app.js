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
    checkLoginStatus();
    loadEnvironment();
    loadHeaders();
    loadToken();
    loadSdkUser();
    loadOboUser();
    loadComparison();
});

// --- Login / Logout ---
async function checkLoginStatus() {
    try {
        const data = await fetchApi('/api/login-status');
        const userEl = document.getElementById('header-user');
        const loginBtn = document.getElementById('btn-login');
        const logoutBtn = document.getElementById('btn-logout');

        if (data.logged_in) {
            userEl.textContent = data.email || data.username || '';
            loginBtn.style.display = 'none';
            logoutBtn.style.display = '';
        } else {
            userEl.textContent = '';
            loginBtn.style.display = '';
            logoutBtn.style.display = 'none';
        }
    } catch (e) {
        console.error('Failed to check login status', e);
    }
}

function doLogin() {
    // Navigating to the app URL triggers the Databricks SSO proxy login flow
    window.location.reload();
}

function doLogout() {
    // Clear all cookies for this domain to end the proxy session,
    // then redirect to the workspace login page so the next visit triggers fresh SSO
    document.cookie.split(';').forEach(c => {
        const name = c.split('=')[0].trim();
        document.cookie = name + '=;expires=Thu, 01 Jan 1970 00:00:00 GMT;path=/';
    });
    // Redirect to a fresh load — the proxy will redirect to SSO login
    window.location.href = '/?logged_out=1';
}

window.doLogin = doLogin;
window.doLogout = doLogout;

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
        const methodBadge = {
            'obo_token': '<span class="tag tag-obo">OBO Token</span>',
            'sp_lookup': '<span class="tag tag-obo">SP Lookup by Email</span>',
            'headers_only': '<span class="tag tag-header">Headers Only</span>',
        }[data.method] || '';

        el.innerHTML = `
            <div style="margin-bottom:12px">${methodBadge}</div>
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
            ${identity.entitlements ? `
                <div style="margin-top:12px">
                    <div style="font-size:13px;font-weight:600;margin-bottom:8px">Entitlements</div>
                    <div>${identity.entitlements.map(e => `<span class="tag" style="margin:2px">${e}</span>`).join(' ')}</div>
                </div>` : ''}
            ${identity.source_headers ? `
                <div style="margin-top:12px">
                    <div style="font-size:13px;font-weight:600;margin-bottom:8px">Source Headers</div>
                    <div class="json-viewer" style="max-height:150px">${syntaxHighlight(identity.source_headers)}</div>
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


// ===================================================================
// Playground
// ===================================================================

let pgActions = {};
let pgAuthMode = 'sp';

// Load available actions into the dropdown
async function loadPlaygroundActions() {
    try {
        pgActions = await fetchApi('/api/playground/actions');
        const select = document.getElementById('pg-action');
        select.innerHTML = '';
        for (const [id, info] of Object.entries(pgActions)) {
            const opt = document.createElement('option');
            opt.value = id;
            const oboTag = info.obo_supported ? '' : ' [SP only]';
            opt.textContent = `${info.label}  —  ${info.description}${oboTag}`;
            select.appendChild(opt);
        }
        // Show code preview for first action
        updateCodePreview();
        select.addEventListener('change', () => { updateCodePreview(); updateInputField(); });
    } catch (e) {
        console.error('Failed to load playground actions', e);
    }
}

function setAuthMode(mode) {
    pgAuthMode = mode;
    document.querySelectorAll('.auth-btn').forEach(b => {
        b.classList.toggle('active', b.dataset.mode === mode);
    });
    updateCodePreview();
}
window.setAuthMode = setAuthMode;

function updateInputField() {
    const actionId = document.getElementById('pg-action').value;
    const info = pgActions[actionId];
    const container = document.getElementById('pg-input-container');
    if (!container) return;

    if (info && info.has_input) {
        container.style.display = '';
        container.innerHTML = `
            <label class="control-label">${info.input_label || 'Input'}</label>
            <input type="text" id="pg-user-input" class="control-select"
                   placeholder="${info.input_placeholder || ''}"
                   style="flex:1;padding:8px 12px" />`;
    } else {
        container.style.display = 'none';
        container.innerHTML = '';
    }
}

function getUserInput() {
    const el = document.getElementById('pg-user-input');
    return el ? el.value : '';
}

function updateCodePreview() {
    const actionId = document.getElementById('pg-action').value;
    const info = pgActions[actionId];
    if (!info) return;

    const codeCard = document.getElementById('pg-code-card');
    codeCard.style.display = '';

    const tagEl = document.getElementById('pg-code-auth-tag');
    tagEl.className = pgAuthMode === 'sp' ? 'tag tag-sp' : 'tag tag-obo';
    tagEl.textContent = pgAuthMode === 'sp' ? 'Service Principal' : 'On-Behalf-Of';

    // Build a readable code snippet
    let setup;
    if (pgAuthMode === 'sp') {
        setup = `from databricks.sdk import WorkspaceClient\n\n# Using the app's Service Principal credentials\nw = WorkspaceClient()\n`;
    } else {
        setup = `from databricks.sdk import WorkspaceClient\nfrom fastapi import Request\n\n# Using the logged-in user's forwarded token (OBO)\ntoken = request.headers["X-Forwarded-Access-Token"]\nw = WorkspaceClient(host=host, token=token)\n`;
    }

    const preview = document.getElementById('pg-code-preview');
    preview.textContent = setup + '\n' + info.code;
}

async function runPlayground() {
    const actionId = document.getElementById('pg-action').value;
    if (!actionId) return;

    const btn = document.getElementById('pg-run');
    btn.disabled = true;
    btn.innerHTML = '<span class="spinner" style="width:14px;height:14px;border-width:2px;margin:0 8px 0 0;vertical-align:middle"></span>Running...';

    // Hide dual result, show single
    document.getElementById('pg-dual-result').style.display = 'none';
    const resultCard = document.getElementById('pg-result-card');
    resultCard.style.display = '';
    document.getElementById('pg-result-content').innerHTML = '<div class="loading"><div class="spinner"></div><div>Executing...</div></div>';

    const startTime = performance.now();
    try {
        const input = encodeURIComponent(getUserInput());
        const data = await fetchApi(`/api/playground/run?action=${actionId}&auth_mode=${pgAuthMode}&user_input=${input}`);
        const elapsed = ((performance.now() - startTime) / 1000).toFixed(2);
        renderPlaygroundResult('pg-result-content', data, elapsed);

        // Update title and tag
        document.getElementById('pg-result-title').textContent = data.label || 'Result';
        const tag = document.getElementById('pg-result-tag');
        tag.className = pgAuthMode === 'sp' ? 'tag tag-sp' : 'tag tag-obo';
        tag.textContent = pgAuthMode === 'sp' ? 'Service Principal' : 'On-Behalf-Of';
    } catch (e) {
        document.getElementById('pg-result-content').innerHTML = `
            <div class="error-block">
                <div class="error-type">Network Error</div>
                <div class="error-msg">${e.message}</div>
            </div>`;
    }

    btn.disabled = false;
    btn.innerHTML = '&#9654; Run';
}
window.runPlayground = runPlayground;

async function runBothModes() {
    const actionId = document.getElementById('pg-action').value;
    if (!actionId) return;

    const btn = document.querySelector('.btn-run-both');
    btn.disabled = true;
    btn.innerHTML = '<span class="spinner" style="width:14px;height:14px;border-width:2px;margin:0 8px 0 0;vertical-align:middle"></span>Running both...';

    // Hide single result, show dual
    document.getElementById('pg-result-card').style.display = 'none';
    document.getElementById('pg-dual-result').style.display = '';
    document.getElementById('pg-dual-sp').innerHTML = '<div class="loading"><div class="spinner"></div><div>Running as SP...</div></div>';
    document.getElementById('pg-dual-obo').innerHTML = '<div class="loading"><div class="spinner"></div><div>Running as OBO...</div></div>';

    // Run both in parallel
    const startSp = performance.now();
    const startObo = performance.now();

    const input = encodeURIComponent(getUserInput());
    const [spData, oboData] = await Promise.all([
        fetchApi(`/api/playground/run?action=${actionId}&auth_mode=sp&user_input=${input}`).catch(e => ({ success: false, error: e.message })),
        fetchApi(`/api/playground/run?action=${actionId}&auth_mode=obo&user_input=${input}`).catch(e => ({ success: false, error: e.message })),
    ]);

    const elapsedSp = ((performance.now() - startSp) / 1000).toFixed(2);
    const elapsedObo = ((performance.now() - startObo) / 1000).toFixed(2);

    renderPlaygroundResult('pg-dual-sp', spData, elapsedSp);
    renderPlaygroundResult('pg-dual-obo', oboData, elapsedObo);

    btn.disabled = false;
    btn.innerHTML = '&#9664;&#9654; Run Both (SP + OBO) Side by Side';
}
window.runBothModes = runBothModes;

function renderPlaygroundResult(elementId, data, elapsed) {
    const el = document.getElementById(elementId);

    if (!data.success) {
        // Scope-not-available: show a friendly explanation instead of a raw error
        if (data.error_type === 'ScopeNotAvailable' && data.obo_scope_info) {
            const info = data.obo_scope_info;
            el.innerHTML = `
                <div class="note" style="border-left:3px solid var(--db-warning);background:#FFFBEB">
                    <strong>OBO scope not available</strong>
                    <p style="margin:8px 0 4px;font-size:13px">
                        This action requires the <code>${info.required}</code> scope, which is not available for OBO tokens.
                    </p>
                    <p style="font-size:13px;margin-bottom:8px">
                        <strong>Available OBO scopes:</strong> ${info.available_obo_scopes.map(s => `<code>${s}</code>`).join(', ')}
                    </p>
                    <p style="font-size:13px;color:var(--db-text-secondary)">
                        Use <span class="tag tag-sp">SP</span> auth mode for this action instead.
                    </p>
                </div>`;
            return;
        }

        // Show header_user info if available alongside the error
        const headerInfo = data.header_user && data.header_user.email
            ? `<div class="note" style="margin-top:12px">
                <strong>User identified from headers:</strong> ${data.header_user.email}
                ${data.header_user.preferred_username ? ` (${data.header_user.preferred_username})` : ''}
               </div>`
            : '';
        el.innerHTML = `
            <div class="error-block">
                <div class="error-type">${data.error_type || 'Error'}</div>
                <div class="error-msg">${data.error}</div>
                ${data.traceback ? `<details><summary style="cursor:pointer;font-size:12px;margin-top:4px">Traceback</summary><div class="error-trace">${data.traceback}</div></details>` : ''}
            </div>
            ${headerInfo}`;
        return;
    }

    const result = data.result;
    const count = Array.isArray(result) ? result.length : 1;
    let modeLabel = data.auth_mode === 'sp' ? 'Service Principal' : 'On-Behalf-Of User';

    // Show fallback note if OBO fell back to SP + headers
    let fallbackNote = '';
    if (data.obo_fallback) {
        modeLabel = `SP (on behalf of ${data.header_user?.email || 'user'})`;
        fallbackNote = `
            <div class="note" style="margin-bottom:12px">
                <strong>OBO Fallback:</strong> ${data.obo_note}
            </div>`;
    }

    el.innerHTML = `
        ${fallbackNote}
        <div class="result-stats">
            <div class="stat">Auth: <span class="stat-value">${modeLabel}</span></div>
            <div class="stat">Items: <span class="stat-value">${count}</span></div>
            <div class="stat">Time: <span class="stat-value">${elapsed}s</span></div>
        </div>
        <div class="json-viewer" style="max-height:500px">${syntaxHighlight(result)}</div>`;
}

// Init playground on load
document.addEventListener('DOMContentLoaded', loadPlaygroundActions);
