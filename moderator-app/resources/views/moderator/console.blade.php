@extends('moderator.layout')

@section('title', 'Device Dashboard · SessionVault Moderator')

@section('content')
    <div class="page-header">
        <div>
            <h2>Remote Device Dashboard</h2>
            <div class="muted">Remote mirror of the extension's <code>dashboard.html</code> (Profiles, Open Tabs, Saved Sessions, Compatibility Matrix, and Activity Log — metadata only).</div>
        </div>
        <div class="inline-form">
            <button type="button" id="btn-sync-dashboard" class="primary">Sync Device Dashboard</button>
            <button type="button" id="btn-console-scan" class="button">Scan Open &amp; Closed</button>
            <button type="button" id="btn-console-save-all" class="button">Save All Active</button>
        </div>
    </div>

    @if ($devices->isEmpty())
        <section class="card">
            <p class="muted" style="margin:0">No devices have checked in yet. Install the extension on a browser first.</p>
        </section>
    @else
        <div id="console-banner" class="notice" style="display:none"></div>

        <section class="card" style="margin-bottom:16px">
            <div class="toolbar" style="margin-bottom:0">
                <div class="field" style="min-width:300px">
                    <label for="console-device">Target Chrome Device</label>
                    <select id="console-device">
                        @foreach ($devices as $device)
                            <option value="{{ $device->id }}" {{ $selectedDeviceId === $device->id ? 'selected' : '' }}>
                                {{ $device->label }} ({{ $device->isOnline() ? 'Online' : 'Offline' }}) — v{{ $device->extension_version }}
                            </option>
                        @endforeach
                    </select>
                </div>
                <div class="muted" id="last-synced-label">
                    Last synced: {{ $syncedAt ? $syncedAt->diffForHumans().' ('.$syncedAt->format('M j, H:i:s').')' : 'Not synced yet — click Sync Device Dashboard' }}
                </div>
            </div>
        </section>

        <section class="stats" style="grid-template-columns: repeat(4, minmax(0, 1fr));">
            <div class="stat"><span>Total Saved Websites</span><strong id="kpi-sites">{{ $snapshot['metrics']['totalSites'] ?? 0 }}</strong></div>
            <div class="stat"><span>Active Saved Profiles</span><strong id="kpi-active" class="online">{{ $snapshot['metrics']['activeSessions'] ?? 0 }}</strong></div>
            <div class="stat"><span>Expired Sessions</span><strong id="kpi-expired" class="offline">{{ $snapshot['metrics']['expiredSessions'] ?? 0 }}</strong></div>
            <div class="stat"><span>Total Snapshots</span><strong id="kpi-total">{{ $snapshot['metrics']['totalSessions'] ?? 0 }}</strong></div>
        </section>

        <div class="filter-tabs" style="margin-bottom:16px">
            <button type="button" class="filter-tab active" data-tab="overview">Overview &amp; Profiles</button>
            <button type="button" class="filter-tab" data-tab="sessions">Saved Sessions</button>
            <button type="button" class="filter-tab" data-tab="compatibility">Compatibility Matrix</button>
            <button type="button" class="filter-tab" data-tab="logs">Activity Log</button>
        </div>

        <div id="tab-overview" class="console-tab">
            <section class="card" style="margin-bottom:20px">
                <div class="toolbar">
                    <h3 style="margin:0; font-size:16px;">Website Profiles</h3>
                </div>
                <div class="table-wrap">
                    <table>
                        <thead><tr><th>Domain / Origin</th><th>Assessment</th><th>Confidence</th><th>State</th><th>Snapshots</th><th>Actions</th></tr></thead>
                        <tbody id="profiles-tbody"></tbody>
                    </table>
                </div>
            </section>

            <section class="card">
                <div class="toolbar">
                    <h3 style="margin:0; font-size:16px;">Open Browser Tabs (<span id="open-tabs-count">0</span>)</h3>
                </div>
                <div class="table-wrap">
                    <table>
                        <thead><tr><th>Title</th><th>Origin</th><th>Active</th><th>Actions</th></tr></thead>
                        <tbody id="tabs-tbody"></tbody>
                    </table>
                </div>
            </section>
        </div>

        <div id="tab-sessions" class="console-tab" style="display:none">
            <section class="card">
                <div class="toolbar">
                    <h3 style="margin:0; font-size:16px;">Saved Session Snapshots</h3>
                </div>
                <div class="table-wrap">
                    <table>
                        <thead><tr><th>Origin</th><th>Label</th><th>Cookies</th><th>Storage Keys</th><th>Expires</th><th>Actions</th></tr></thead>
                        <tbody id="sessions-tbody"></tbody>
                    </table>
                </div>
            </section>
        </div>

        <div id="tab-compatibility" class="console-tab" style="display:none">
            <section class="card">
                <div class="toolbar">
                    <h3 style="margin:0; font-size:16px;">Compatibility Matrix</h3>
                </div>
                <div class="table-wrap">
                    <table>
                        <thead><tr><th>Origin</th><th>Confidence</th><th>Restoration Supported</th><th>Summary</th></tr></thead>
                        <tbody id="compat-tbody"></tbody>
                    </table>
                </div>
            </section>
        </div>

        <div id="tab-logs" class="console-tab" style="display:none">
            <section class="card">
                <div class="toolbar">
                    <h3 style="margin:0; font-size:16px;">Extension Activity Log</h3>
                </div>
                <div class="table-wrap">
                    <table>
                        <thead><tr><th>Type</th><th>Origin</th><th>Status</th><th>Summary</th></tr></thead>
                        <tbody id="logs-tbody"></tbody>
                    </table>
                </div>
            </section>
        </div>
    @endif
@endsection

@push('scripts')
<script>
(function () {
    const csrfToken = @json(csrf_token());
    const deviceSelect = document.getElementById('console-device');
    const banner = document.getElementById('console-banner');
    let currentSnapshot = @json($snapshot);

    function showBanner(msg, isError) {
        if (!banner) return;
        banner.textContent = msg;
        banner.className = isError ? 'error-box' : 'notice';
        banner.style.display = 'block';
    }

    function escapeHtml(str) {
        return String(str ?? '')
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;');
    }

    function renderSnapshot(snap) {
        if (!snap) return;
        currentSnapshot = snap;
        document.getElementById('kpi-sites').textContent = snap.metrics?.totalSites ?? 0;
        document.getElementById('kpi-active').textContent = snap.metrics?.activeSessions ?? 0;
        document.getElementById('kpi-expired').textContent = snap.metrics?.expiredSessions ?? 0;
        document.getElementById('kpi-total').textContent = snap.metrics?.totalSessions ?? 0;

        const profiles = Array.isArray(snap.profiles) ? snap.profiles : [];
        const pBody = document.getElementById('profiles-tbody');
        pBody.innerHTML = profiles.length === 0
            ? '<tr><td colspan="6" class="muted">No website profiles on this device yet. Click Scan Open &amp; Closed or Sync Device Dashboard.</td></tr>'
            : profiles.map((p) => `
                <tr>
                    <td><strong>${escapeHtml(p.domain)}</strong><div class="muted">${escapeHtml(p.origin)}</div></td>
                    <td>${escapeHtml(p.overallAssessment || '—')}</td>
                    <td>${escapeHtml(p.confidence || '—')} (${p.confidenceScore ?? 0}%)</td>
                    <td>${escapeHtml(p.lifecycleState || '—')}</td>
                    <td>${p.sessionCount ?? 0}</td>
                    <td>
                        <div class="inline-form">
                            <button type="button" class="compact" data-act="inspect" data-origin="${escapeHtml(p.origin)}">Inspect</button>
                            <button type="button" class="compact primary" data-act="save" data-origin="${escapeHtml(p.origin)}">Save Session</button>
                            <button type="button" class="compact danger" data-act="delete-profile" data-origin="${escapeHtml(p.origin)}">Delete</button>
                        </div>
                    </td>
                </tr>
            `).join('');

        const tabs = Array.isArray(snap.openTabs) ? snap.openTabs : [];
        document.getElementById('open-tabs-count').textContent = tabs.length;
        const tBody = document.getElementById('tabs-tbody');
        tBody.innerHTML = tabs.length === 0
            ? '<tr><td colspan="4" class="muted">No open HTTP(S) tabs reported.</td></tr>'
            : tabs.map((t) => `
                <tr>
                    <td>${escapeHtml(t.title)}</td>
                    <td>${escapeHtml(t.origin)}</td>
                    <td>${t.active ? '<span class="online">Active</span>' : 'Background'}</td>
                    <td>
                        <div class="inline-form">
                            <button type="button" class="compact" data-act="inspect" data-origin="${escapeHtml(t.origin)}">Inspect</button>
                            <button type="button" class="compact primary" data-act="save" data-origin="${escapeHtml(t.origin)}">Save Session</button>
                        </div>
                    </td>
                </tr>
            `).join('');

        const sessions = Array.isArray(snap.sessions) ? snap.sessions : [];
        const sBody = document.getElementById('sessions-tbody');
        sBody.innerHTML = sessions.length === 0
            ? '<tr><td colspan="6" class="muted">No saved session snapshots on this device yet.</td></tr>'
            : sessions.map((s) => `
                <tr>
                    <td>${escapeHtml(s.origin)}</td>
                    <td><strong>${escapeHtml(s.label)}</strong></td>
                    <td>${s.cookieCount ?? 0}</td>
                    <td>${s.storageKeyCount ?? 0}</td>
                    <td>${escapeHtml(s.expirationLabel || '—')}</td>
                    <td>
                        <div class="inline-form">
                            <button type="button" class="compact" data-act="restore" data-session="${escapeHtml(s.id)}">Restore</button>
                            <button type="button" class="compact danger" data-act="delete-session" data-session="${escapeHtml(s.id)}">Delete</button>
                        </div>
                    </td>
                </tr>
            `).join('');

        const cBody = document.getElementById('compat-tbody');
        cBody.innerHTML = profiles.length === 0
            ? '<tr><td colspan="4" class="muted">No compatibility data yet.</td></tr>'
            : profiles.map((p) => `
                <tr>
                    <td>${escapeHtml(p.origin)}</td>
                    <td>${escapeHtml(p.confidence || '—')} (${p.confidenceScore ?? 0}%)</td>
                    <td>${p.restorationSupported ? '<span class="online">Supported</span>' : '<span class="offline">Limited</span>'}</td>
                    <td>${escapeHtml(p.compatibilitySummary || '—')}</td>
                </tr>
            `).join('');

        const logs = Array.isArray(snap.auditLogs) ? snap.auditLogs : [];
        const lBody = document.getElementById('logs-tbody');
        lBody.innerHTML = logs.length === 0
            ? '<tr><td colspan="4" class="muted">No activity logs yet.</td></tr>'
            : logs.map((l) => `
                <tr>
                    <td>${escapeHtml(l.type)}</td>
                    <td>${escapeHtml(l.origin || '—')}</td>
                    <td>${escapeHtml(l.status || '—')}</td>
                    <td>${escapeHtml(l.summary || '')}</td>
                </tr>
            `).join('');
    }

    async function runDeviceCommand(command, payload = {}) {
        const deviceId = deviceSelect?.value;
        if (!deviceId) return null;
        showBanner(`Running ${command.replaceAll('_', ' ')} on device…`, false);

        const storeUrl = @json(route('moderator.devices.commands.store', ['device' => '__DEV__'])).replace('__DEV__', encodeURIComponent(deviceId));
        const resp = await fetch(storeUrl, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'Accept': 'application/json',
                'X-CSRF-TOKEN': csrfToken,
            },
            body: JSON.stringify({ command, ...payload }),
        });
        const data = await resp.json();
        if (!resp.ok) throw new Error(data?.message || 'Command failed.');

        if (data.status === 'completed') return data;
        if (data.status === 'failed') throw new Error(data.errorMessage || 'Device execution failed.');

        const pollUrl = @json(route('moderator.commands.show', ['command' => '__CMD__'])).replace('__CMD__', encodeURIComponent(data.commandId));
        return await new Promise((resolve, reject) => {
            const timer = setInterval(async () => {
                try {
                    const r = await fetch(pollUrl, { headers: { 'Accept': 'application/json' } });
                    const d = await r.json();
                    if (d.status === 'completed') {
                        clearInterval(timer);
                        resolve(d);
                    } else if (d.status === 'failed') {
                        clearInterval(timer);
                        reject(new Error(d.errorMessage || 'Device execution failed.'));
                    }
                } catch {
                    // keep polling
                }
            }, 500);
        });
    }

    async function syncDashboard() {
        try {
            const res = await runDeviceCommand('sync_dashboard_state');
            if (res?.result) {
                renderSnapshot(res.result);
                document.getElementById('last-synced-label').textContent = 'Last synced: just now';
                showBanner('Device dashboard synced.', false);
            }
        } catch (err) {
            showBanner(err.message, true);
        }
    }

    document.querySelectorAll('.filter-tab[data-tab]').forEach((btn) => {
        btn.addEventListener('click', () => {
            document.querySelectorAll('.filter-tab[data-tab]').forEach((b) => b.classList.remove('active'));
            btn.classList.add('active');
            document.querySelectorAll('.console-tab').forEach((t) => { t.style.display = 'none'; });
            document.getElementById(`tab-${btn.dataset.tab}`).style.display = 'block';
        });
    });

    if (deviceSelect) {
        deviceSelect.addEventListener('change', () => {
            const url = new URL(window.location.href);
            url.searchParams.set('device_id', deviceSelect.value);
            window.location.href = url.toString();
        });
    }

    document.getElementById('btn-sync-dashboard')?.addEventListener('click', syncDashboard);

    document.getElementById('btn-console-scan')?.addEventListener('click', async () => {
        try {
            const res = await runDeviceCommand('scan_open_closed');
            showBanner(`Scan complete: ${res.result?.openCount ?? 0} open, ${res.result?.closedCount ?? 0} closed.`, false);
            await syncDashboard();
        } catch (err) {
            showBanner(err.message, true);
        }
    });

    document.getElementById('btn-console-save-all')?.addEventListener('click', async () => {
        try {
            const res = await runDeviceCommand('save_all_active');
            showBanner(`Saved ${res.result?.savedCount ?? 0} of ${res.result?.totalDiscovered ?? 0} active session(s) locally on device.`, false);
            await syncDashboard();
        } catch (err) {
            showBanner(err.message, true);
        }
    });

    document.addEventListener('click', async (e) => {
        const btn = e.target.closest('button[data-act]');
        if (!btn) return;
        const act = btn.dataset.act;
        try {
            if (act === 'inspect') {
                const res = await runDeviceCommand('inspect_site', { origin: btn.dataset.origin });
                showBanner(`Inspected ${res.result?.origin}: ${res.result?.overallAssessment} (${res.result?.confidenceScore}%).`, false);
            } else if (act === 'save') {
                const res = await runDeviceCommand('save_session', { origin: btn.dataset.origin });
                showBanner(`Saved session for ${res.result?.origin} (${res.result?.cookieCount ?? 0} cookies saved locally).`, false);
            } else if (act === 'restore') {
                const res = await runDeviceCommand('restore_session', { sessionId: btn.dataset.session });
                showBanner(`${res.result?.resultLabel || 'Restore'}: ${res.result?.summary || ''}`, false);
            } else if (act === 'delete-session') {
                await runDeviceCommand('delete_session', { sessionId: btn.dataset.session });
                showBanner('Session snapshot deleted from device.', false);
            } else if (act === 'delete-profile') {
                await runDeviceCommand('delete_profile', { origin: btn.dataset.origin });
                showBanner(`Deleted profile for ${btn.dataset.origin} from device.`, false);
            }
            await syncDashboard();
        } catch (err) {
            showBanner(err.message, true);
        }
    });

    if (currentSnapshot) {
        renderSnapshot(currentSnapshot);
    }
})();
</script>
@endpush
