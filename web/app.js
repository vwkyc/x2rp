// x2rp admin console.

const pick = selector => document.querySelector(selector);
const pickAll = selector => document.querySelectorAll(selector);

const state = {
  connectors: [],
  routes: [],
  connectorId: null, // connector open in the detail dialog
  routeId: null,  // route open in the editor; null while creating
};

// Values are interpolated into HTML text and attributes, so quotes are escaped too.
const HTML_ENTITIES = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };
const html = value => String(value ?? '').replace(/[&<>"']/g, ch => HTML_ENTITIES[ch]);

const splitList = text => String(text || '').split(',').map(item => item.trim()).filter(Boolean);

function csrfToken() {
  const match = document.cookie.match(/(?:^|;\s*)__Host-x2rp_csrf=([^;]*)/);
  return match ? match[1] : null;
}

async function request(method, path, payload, extraHeaders) {
  const headers = { ...extraHeaders };
  if (payload) headers['Content-Type'] = 'application/json';
  if (method !== 'GET') {
    const token = csrfToken();
    if (token) headers['X-CSRF-Token'] = token;
  }
  const response = await fetch('/api' + path, {
    method,
    headers,
    credentials: 'same-origin',
    cache: 'no-store',
    body: payload ? JSON.stringify(payload) : undefined,
  });
  if (response.status === 401) {
    window.location.href = '/login.html';
    return new Promise(() => {});
  }
  if (response.status === 204) return null;
  const text = await response.text();
  if (!response.ok) {
    const error = new Error(`${response.status} ${text || response.statusText}`.trim());
    error.status = response.status;
    throw error;
  }
  if (!text) return null;
  try { return JSON.parse(text); } catch { return text; }
}

function timeAgo(iso) {
  if (!iso) return 'Never';
  const ts = new Date(iso).getTime();
  if (Number.isNaN(ts)) return 'Never';
  const seconds = Math.max(0, (Date.now() - ts) / 1000);
  if (seconds < 60) return 'Just now';
  for (const [size, unit] of [[86400, 'day'], [3600, 'hour'], [60, 'minute']]) {
    if (seconds >= size) {
      const count = Math.floor(seconds / size);
      return `${count} ${unit}${count === 1 ? '' : 's'} ago`;
    }
  }
  return 'Just now';
}

// ── Dialogs ──

const showSheet = id => pick('#' + id).classList.remove('is-hidden');
function closeOverlay(overlay) {
  overlay.classList.add('is-hidden');
  if (overlay.id === 'sheet-install') pick('#install-command').textContent = '';
}
const hideSheet = id => closeOverlay(pick('#' + id));

pickAll('.overlay').forEach(overlay => {
  // Backdrop clicks close; clicks inside the dialog do not.
  overlay.addEventListener('click', event => {
    if (event.target === overlay) closeOverlay(overlay);
  });
});
pickAll('.sheet-close, [data-close]').forEach(button =>
  button.addEventListener('click', () => closeOverlay(button.closest('.overlay'))));
document.addEventListener('keydown', event => {
  if (event.key === 'Escape') pickAll('.overlay').forEach(closeOverlay);
});

// ── Data ──

async function refresh(passive = false) {
  const headers = passive ? { 'X-Passive-Poll': '1' } : undefined;
  try {
    const [connectors, routes] = await Promise.all([
      request('GET', '/connectors', undefined, headers),
      request('GET', '/resources', undefined, headers),
    ]);
    state.connectors = connectors || [];
    state.routes = routes || [];
    drawConnectors();
    drawRoutes();
    return true;
  } catch {
    return false;
  }
}

// ── Views ──

function showView(name) {
  pickAll('.tab').forEach(tab => tab.classList.toggle('is-current', tab.dataset.view === name));
  pickAll('.view').forEach(view => view.classList.toggle('is-hidden', view.id !== 'view-' + name));
}

pickAll('.tab').forEach(tab => tab.addEventListener('click', () => showView(tab.dataset.view)));

function emptyState(title, hint) {
  return `<div class="empty"><strong>${html(title)}</strong>${html(hint)}</div>`;
}

// ── Connectors ──

const connectionText = c => c.transport ? 'Connected over ' + c.transport : 'Offline';

function drawConnectors() {
  const list = pick('#connector-list');
  if (!state.connectors.length) {
    list.innerHTML = emptyState('No connectors yet', 'Create one to reach services on another network.');
    return;
  }
  const rows = state.connectors.map(c => `
    <div class="list-row" data-id="${html(c.id)}">
      <div class="col col-primary">${html(c.name)}</div>
      <div class="col"><span class="link-state"><span class="link-dot${c.transport ? ' is-up' : ''}"></span>${html(connectionText(c))}</span></div>
      <div class="col col-muted">${html(timeAgo(c.last_seen))}</div>
    </div>`).join('');
  list.innerHTML = `
    <div class="list list-connectors">
      <div class="list-head"><div>Name</div><div>Status</div><div>Last seen</div></div>
      ${rows}
    </div>`;
  list.querySelectorAll('.list-row').forEach(row =>
    row.addEventListener('click', () => showConnector(row.dataset.id)));
}

function showConnector(id) {
  const c = state.connectors.find(c => c.id === id);
  if (!c) return;
  state.connectorId = id;
  pick('#connector-title').textContent = c.name;
  pick('#connector-state').textContent = connectionText(c);
  const seen = pick('#connector-heartbeat');
  seen.textContent = timeAgo(c.last_seen);
  seen.title = c.last_seen ? new Date(c.last_seen).toLocaleString() : '';
  pick('#connector-wss').checked = !!c.force_wss;
  showSheet('sheet-connector');
}

pick('#connector-wss').addEventListener('change', async event => {
  const on = event.target.checked;
  try {
    // The server drops the live session so the connector reconnects with the new transport.
    await request('PUT', '/connectors/' + state.connectorId, { force_wss: on });
    refresh();
  } catch (error) {
    event.target.checked = !on;
    alert(error.message || 'Could not update the connector');
  }
});

function presentInstallCommand(command) {
  pick('#install-command').textContent = command;
  pick('#copy-install').textContent = 'Copy';
  showSheet('sheet-install');
}

pick('#copy-install').addEventListener('click', event => {
  const command = pick('#install-command').textContent.trim();
  if (!navigator.clipboard?.writeText) {
    event.target.textContent = 'Copy failed';
    return;
  }
  navigator.clipboard.writeText(command).then(
    () => { event.target.textContent = 'Copied'; },
    () => { event.target.textContent = 'Copy failed'; });
});

pick('#rotate-token').addEventListener('click', async event => {
  if (!confirm('Regenerate the token? The connector disconnects until it is reinstalled with the new command.')) return;
  const button = event.currentTarget;
  button.disabled = true;
  try {
    const issued = await request('POST', '/connectors/' + state.connectorId + '/token');
    hideSheet('sheet-connector');
    presentInstallCommand(issued.install_command);
    refresh();
  } catch (error) {
    alert('Failed: ' + error.message);
  } finally {
    button.disabled = false;
  }
});

pick('#remove-connector').addEventListener('click', async event => {
  const inUse = state.routes.filter(r => r.connector_id === state.connectorId);
  if (inUse.length) {
    alert('Still used by ' + inUse.map(r => r.subdomain).join(', ') + '. Move or delete those routes first.');
    return;
  }
  if (!confirm('Delete this connector?')) return;
  const button = event.currentTarget;
  button.disabled = true;
  try {
    await request('DELETE', '/connectors/' + state.connectorId);
    hideSheet('sheet-connector');
    refresh();
  } catch (error) {
    alert('Failed: ' + error.message);
  } finally {
    button.disabled = false;
  }
});

pick('#add-connector').addEventListener('click', () => {
  pick('#add-connector-form').reset();
  showSheet('sheet-add-connector');
  pick('#add-connector-name').focus();
});

pick('#add-connector-form').addEventListener('submit', async event => {
  event.preventDefault();
  const submit = event.target.querySelector('[type="submit"]');
  submit.disabled = true;
  try {
    const name = pick('#add-connector-name').value.trim();
    if (!name) return;
    const created = await request('POST', '/connectors', { name });
    hideSheet('sheet-add-connector');
    presentInstallCommand(created.install_command);
    refresh();
  } catch (error) {
    alert(error.status === 409 ? 'A connector with that name already exists.' : error.message || 'Failed');
  } finally {
    submit.disabled = false;
  }
});

// ── Routes ──

function connectorName(id) {
  if (!id) return 'This server';
  return state.connectors.find(c => c.id === id)?.name ?? 'Unknown';
}

function drawRoutes() {
  const list = pick('#route-list');
  if (!state.routes.length) {
    list.innerHTML = emptyState('No routes yet', 'Add one to publish a service under a subdomain.');
    return;
  }
  const rows = state.routes.map(r => `
    <div class="list-row" data-id="${html(r.id)}">
      <div class="col col-primary">${html(r.subdomain)}</div>
      <div class="col col-code">${html(r.target)}</div>
      <div class="col"><span class="tag">${html(connectorName(r.connector_id))}</span></div>
      <div class="col col-end"><label class="switch" data-id="${html(r.id)}"><input type="checkbox" aria-label="Enabled"${r.enabled ? ' checked' : ''}><span class="switch-rail"></span></label></div>
    </div>`).join('');
  list.innerHTML = `
    <div class="list list-routes">
      <div class="list-head"><div>Subdomain</div><div>Target</div><div>Via</div><div class="col-end">On</div></div>
      ${rows}
    </div>`;
  list.querySelectorAll('.list-row').forEach(row =>
    row.addEventListener('click', () => showRoute(row.dataset.id)));
  list.querySelectorAll('.switch').forEach(toggle => {
    toggle.addEventListener('click', event => event.stopPropagation());
    const box = toggle.querySelector('input');
    box.addEventListener('change', () => setEnabled(toggle.dataset.id, box.checked));
  });
}

async function setEnabled(id, enabled) {
  const route = state.routes.find(r => r.id === id);
  if (!route) return;
  const before = route.enabled;
  route.enabled = enabled;
  try {
    await request('PUT', '/resources/' + id, { enabled });
  } catch (error) {
    route.enabled = before;
    drawRoutes();
    alert(error.message || 'Could not update the route');
  }
}

// `URL` normalizes the hostname first: lowercase, dotted-quad, bracketed IPv6.
const isThisHost = hostname =>
  hostname === 'localhost' || hostname === '[::1]' || /^127\.\d+\.\d+\.\d+$/.test(hostname);

function targetProblem(target, connectorId) {
  let url;
  try { url = new URL(target); } catch { return 'Enter a full URL, like http://127.0.0.1:8080'; }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') return 'The target must use http:// or https://';
  if (url.username || url.password) return 'Target must not include embedded credentials';
  if ((url.pathname && url.pathname !== '/') || url.search || url.hash)
    return 'The target is an origin only: no path or query';
  if (!connectorId && !isThisHost(url.hostname))
    return 'Without a connector the target must be on this server (127.0.0.1, ::1 or localhost).';
  if (!connectorId && url.port === '8800')
    return 'Port 8800 is reserved for the admin API.';
  // A connector reaches the origin over plain TCP.
  if (connectorId && url.protocol !== 'http:') return 'Targets behind a connector must use http://';
  return null;
}

function syncOriginHints() {
  const viaConnector = !!pick('#route-via').value;
  pick('#route-origin').placeholder = viaConnector ? 'http://192.168.1.20:8080' : 'http://127.0.0.1:8080';
  pick('#route-origin-help').textContent = viaConnector
    ? 'An address the connector can reach on its network.'
    : 'A service on this server: 127.0.0.1, ::1 or localhost.';
}

pick('#route-via').addEventListener('change', syncOriginHints);

const RATE_HELP = {
  default: '500 requests per minute per client, burst 220.',
  custom: 'Per-client limit for this route. Leave burst empty to scale automatically.',
  off: 'No per-client request limit on this route.',
};

function syncRateFields() {
  const mode = pick('#route-rate-mode').value;
  const custom = mode === 'custom';
  pick('#route-rate-custom').classList.toggle('is-hidden', !custom);
  pick('#route-rate-rpm').required = custom;
  pick('#route-rate-rpm').disabled = !custom;
  pick('#route-rate-burst').disabled = !custom;
  pick('#route-rate-help').textContent = RATE_HELP[mode] || '';
}

pick('#route-rate-mode').addEventListener('change', syncRateFields);

// A route may still name a connector that has since been deleted.
function connectorOptions(selectedId) {
  const options = [{ id: '', name: 'This server' }, ...state.connectors];
  if (selectedId && !state.connectors.some(c => c.id === selectedId)) {
    options.push({ id: selectedId, name: 'Unknown connector (' + selectedId.slice(0, 8) + ')' });
  }
  pick('#route-via').innerHTML = options
    .map(o => `<option value="${html(o.id)}">${html(o.name)}</option>`).join('');
  pick('#route-via').value = selectedId || '';
  syncOriginHints();
}

function openEditor(route) {
  state.routeId = route?.id ?? null;
  pick('#route-form').reset();
  connectorOptions(route?.connector_id);
  pick('#route-subdomain').value = route?.subdomain ?? '';
  pick('#route-origin').value = route?.target ?? '';
  pick('#route-allow').value = (route?.allowed_client_cidrs || []).join(', ');
  const rpm = route?.rate_limit_rpm;
  const burst = route?.rate_limit_burst;
  const mode = rpm === 0 ? 'off' : rpm > 0 ? 'custom' : 'default';
  pick('#route-rate-mode').value = mode;
  pick('#route-rate-rpm').value = mode === 'custom' ? String(rpm) : '';
  pick('#route-rate-burst').value = mode === 'custom' && burst != null ? String(burst) : '';
  syncRateFields();
  pick('#route-title').textContent = route ? route.subdomain : 'New route';
  pick('#route-save').textContent = route ? 'Save' : 'Create';
  pick('#remove-route').classList.toggle('is-hidden', !route);
  showSheet('sheet-route');
}

function showRoute(id) {
  const route = state.routes.find(r => r.id === id);
  if (route) openEditor(route);
}

pick('#add-route').addEventListener('click', () => {
  openEditor(null);
  pick('#route-subdomain').focus();
});

pick('#route-form').addEventListener('submit', async event => {
  event.preventDefault();
  const submit = event.target.querySelector('[type="submit"]');
  submit.disabled = true;
  try {
    const subdomain = pick('#route-subdomain').value.trim();
    const target = pick('#route-origin').value.trim();
    const connector_id = pick('#route-via').value || null;
    const problem = targetProblem(target, connector_id);
    if (problem) { alert(problem); return; }

    const rateMode = pick('#route-rate-mode').value;
    let rate_limit_rpm = null;
    let rate_limit_burst = null;
    if (rateMode === 'off') {
      rate_limit_rpm = 0;
    } else if (rateMode === 'custom') {
      const rpmText = pick('#route-rate-rpm').value.trim();
      const parsedRpm = Number(rpmText);
      if (!rpmText || !Number.isInteger(parsedRpm) || parsedRpm < 1 || parsedRpm > 1000000) {
        alert('Requests per minute must be a whole number between 1 and 1,000,000.');
        return;
      }
      rate_limit_rpm = parsedRpm;
      const burstText = pick('#route-rate-burst').value.trim();
      if (burstText) {
        const parsedBurst = Number(burstText);
        if (!Number.isInteger(parsedBurst) || parsedBurst < 1 || parsedBurst > 100000) {
          alert('Burst must be a whole number between 1 and 100,000.');
          return;
        }
        rate_limit_burst = parsedBurst;
      }
    }

    const body = {
      subdomain,
      target,
      connector_id,
      allowed_client_cidrs: splitList(pick('#route-allow').value),
      rate_limit_rpm,
      rate_limit_burst,
    };
    await (state.routeId
      ? request('PUT', '/resources/' + state.routeId, body)
      : request('POST', '/resources', body));

    hideSheet('sheet-route');
    refresh();
  } catch (error) {
    alert(error.status === 409 ? 'That subdomain is already in use.' : error.message || 'Failed');
  } finally {
    submit.disabled = false;
  }
});

pick('#remove-route').addEventListener('click', async event => {
  if (!confirm('Delete this route?')) return;
  const button = event.currentTarget;
  button.disabled = true;
  try {
    await request('DELETE', '/resources/' + state.routeId);
    hideSheet('sheet-route');
    refresh();
  } catch (error) {
    alert('Failed: ' + error.message);
  } finally {
    button.disabled = false;
  }
});

// ── Start ──

refresh().then(ok => {
  if (!ok) alert('Failed to load console data. Please reload.');
});
setInterval(() => refresh(true), 30000);
