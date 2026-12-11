@extends('moderator.layout')

@section('title', 'Site & Session Control · SessionVault Moderator')

@section('content')
    <div class="page-header">
        <div>
            <h2>Site &amp; Session Control</h2>
            <div class="muted">Remote mirror of the extension's <strong>Inspect Site</strong>, <strong>Save Session</strong>, and <strong>Scan Open &amp; Closed</strong> workspace for any connected Chrome device.</div>
        </div>
        <a class="button compact" href="{{ route('moderator.operations', ['device_id' => $selectedDeviceId]) }}">Refresh</a>
    </div>

    @if ($devices->isEmpty())
        <section class="card">
            <p class="muted" style="margin:0">No devices have checked in yet. Generate &amp; install the extension first so a device appears here.</p>
        </section>
    @else
        <div id="live-banner" class="notice" style="display:none"></div>

        <section class="card" style="margin-bottom:20px">
            <div class="form-grid" style="margin-bottom:16px">
                <div class="field">
                    <label for="target-device">Target Chrome Device</label>
                    <select id="target-device">
                        @foreach ($devices as $device)
                            <option value="{{ $device->id }}" {{ $selectedDeviceId === $device->id ? 'selected' : '' }}>
                                {{ $device->label }} ({{ $device->isOnline() ? 'Online' : 'Offline' }}) — v{{ $device->extension_version }}
                            </option>
                        @endforeach
                    </select>
                </div>

                <div class="field">
                    <label for="discovered-site-select">Active / Discovered Sessions</label>
                    <select id="discovered-site-select">
                        <option value="">Active tab on device (or enter URL below)</option>
                        @foreach ($discoveredSites as $site)
                            <option value="{{ $site['origin'] }}">
                                [{{ ($site['discoverySource'] ?? '') === 'open_tab' ? 'Open Tab' : 'Closed Tab' }}] {{ $site['domain'] ?? $site['origin'] }} — {{ $site['overallAssessment'] ?? $site['confidence'] ?? '' }}
                            </option>
                        @endforeach
                    </select>
                </div>
            </div>

            <div id="site-summary-panel" class="stats" style="grid-template-columns: repeat(4, minmax(0, 1fr)); margin: 0 0 16px; display: {{ count($discoveredSites) > 0 ? 'grid' : 'none' }};">
                <div class="stat"><span>Assessment</span><strong id="sum-assessment" style="font-size:15px">—</strong></div>
                <div class="stat"><span>Confidence</span><strong id="sum-confidence" style="font-size:15px">—</strong></div>
                <div class="stat"><span>Auth Cookies</span><strong id="sum-auth-cookies" style="font-size:18px">0</strong></div>
                <div class="stat"><span>Total Cookies</span><strong id="sum-total-cookies" style="font-size:18px">0</strong></div>
            </div>

            <div class="form-grid" style="margin-bottom:16px">
                <div class="field">
                    <label for="custom-origin">Site URL / Origin Override (Optional)</label>
                    <input id="custom-origin" type="url" placeholder="https://example.com (overrides dropdown)">
                </div>
                <div class="field">
                    <label for="session-label">Save Session Label (Optional)</label>
                    <input id="session-label" type="text" maxlength="80" placeholder="e.g. Work account">
                </div>
            </div>

            <div style="display:flex; gap:10px; flex-wrap:wrap; align-items:center;">
                <button type="button" id="btn-remote-inspect" class="button">Inspect Site</button>
                <button type="button" id="btn-remote-save" class="primary">Save Session</button>
                <button type="button" id="btn-remote-scan" class="button">Scan Open &amp; Closed</button>
            </div>
        </section>

        <section class="card">
            <div class="toolbar">
                <div>
                    <h3 style="margin:0 0 4px; font-size:16px;">Command History &amp; Results</h3>
                    <div class="muted">Metadata summaries only — cookie values are never uploaded.</div>
                </div>
                @if ($commands->isNotEmpty())
                    <form method="post" action="{{ route('moderator.commands.clear') }}">
                        @csrf
                        @method('DELETE')
                        <button type="submit" class="compact danger">Delete All History</button>
                    </form>
                @endif
            </div>
            <div class="table-wrap">
                <table>
                    <thead>
                    <tr>
                        <th>Device</th>
                        <th>Action</th>
                        <th>Target</th>
                        <th>Status</th>
                        <th>Result Summary</th>
                        <th>Queued</th>
                    </tr>
                    </thead>
                    <tbody>
                    @forelse ($commands as $cmd)
                        <tr>
                            <td><strong>{{ $cmd->device?->label ?? 'Removed device' }}</strong></td>
                            <td>
                                @if ($cmd->command === 'inspect_site')
                                    Inspect Site
                                @elseif ($cmd->command === 'save_session')
                                    Save Session
                                @else
                                    Scan Open &amp; Closed
                                @endif
                            </td>
                            <td>{{ $cmd->payload['origin'] ?? ($cmd->command === 'scan_open_closed' ? 'All open & closed tabs' : 'Active tab') }}</td>
                            <td>
                                @if ($cmd->status === 'completed')
                                    <span class="status-badge online"><span class="dot"></span>Completed</span>
                                @elseif ($cmd->status === 'failed')
                                    <span class="status-badge offline" style="color:#f85149; border-color:#5a272b; background:rgba(248,81,73,0.12)"><span class="dot"></span>Failed</span>
                                @else
                                    <span class="status-badge offline"><span class="dot"></span>Pending</span>
                                @endif
                            </td>
                            <td>
                                @if ($cmd->status === 'failed')
                                    <span style="color:#f85149">{{ $cmd->error_message ?? 'Execution failed' }}</span>
                                @elseif ($cmd->status === 'completed' && is_array($cmd->result))
                                    @if ($cmd->command === 'inspect_site')
                                        {{ $cmd->result['origin'] ?? '' }} · {{ $cmd->result['confidence'] ?? '' }} ({{ $cmd->result['confidenceScore'] ?? 0 }}%) · {{ $cmd->result['overallAssessment'] ?? '' }} · {{ $cmd->result['authCookieCount'] ?? 0 }} auth / {{ $cmd->result['totalCookies'] ?? 0 }} cookies
                                    @elseif ($cmd->command === 'save_session')
                                        {{ $cmd->result['origin'] ?? '' }} · "{{ $cmd->result['label'] ?? 'Snapshot' }}" · {{ $cmd->result['cookieCount'] ?? 0 }} cookie(s) saved locally
                                    @else
                                        {{ $cmd->result['openCount'] ?? 0 }} open, {{ $cmd->result['closedCount'] ?? 0 }} closed · {{ $cmd->result['recordCount'] ?? 0 }} cookie record(s) across {{ $cmd->result['siteCount'] ?? 0 }} site(s)
                                    @endif
                                @else
                                    <span class="muted">Waiting for next device heartbeat…</span>
                                @endif
                            </td>
                            <td>{{ $cmd->created_at->diffForHumans() }}</td>
                        </tr>
                    @empty
                        <tr><td colspan="6" class="muted">No remote commands queued yet.</td></tr>
                    @endforelse
                    </tbody>
                </table>
            </div>
        </section>
    @endif
@endsection

@push('scripts')
<script>
(function () {
    const csrfToken = @json(csrf_token());
    const deviceSelect = document.getElementById('target-device');
    const siteSelect = document.getElementById('discovered-site-select');
    const customOriginInput = document.getElementById('custom-origin');
    const sessionLabelInput = document.getElementById('session-label');
    const banner = document.getElementById('live-banner');
    const summaryPanel = document.getElementById('site-summary-panel');
    let discoveredSites = @json($discoveredSites);

    function showBanner(msg, isError) {
        if (!banner) return;
        banner.textContent = msg;
        banner.className = isError ? 'error-box' : 'notice';
        banner.style.display = 'block';
    }

    function updateSummaryFromSite(site) {
        if (!site || !summaryPanel) return;
        summaryPanel.style.display = 'grid';
        document.getElementById('sum-assessment').textContent = site.overallAssessment || '—';
        document.getElementById('sum-confidence').textContent = site.confidence ? `${site.confidence} (${site.confidenceScore ?? 0}%)` : '—';
        document.getElementById('sum-auth-cookies').textContent = String(site.authCookieCount ?? 0);
        document.getElementById('sum-total-cookies').textContent = String(site.totalCookies ?? 0);
    }

    function repopulateSiteDropdown(sites) {
        if (!siteSelect) return;
        discoveredSites = Array.isArray(sites) ? sites : [];
        siteSelect.innerHTML = '<option value="">Active tab on device (or enter URL below)</option>';
        for (const site of discoveredSites) {
            const opt = document.createElement('option');
            opt.value = site.origin;
            const src = site.discoverySource === 'open_tab' ? 'Open Tab' : 'Closed Tab';
            opt.textContent = `[${src}] ${site.domain || site.origin} — ${site.overallAssessment || site.confidence || ''}`;
            siteSelect.appendChild(opt);
        }
        if (discoveredSites.length > 0) {
            siteSelect.value = discoveredSites[0].origin;
            updateSummaryFromSite(discoveredSites[0]);
        }
    }

    if (siteSelect) {
        siteSelect.addEventListener('change', function () {
            const match = discoveredSites.find((s) => s.origin === siteSelect.value);
            if (match) updateSummaryFromSite(match);
        });
    }

    if (deviceSelect) {
        deviceSelect.addEventListener('change', function () {
            const url = new URL(window.location.href);
            url.searchParams.set('device_id', deviceSelect.value);
            window.location.href = url.toString();
        });
    }

    function getSelectedOrigin() {
        const custom = (customOriginInput?.value || '').trim();
        if (custom) return custom;
        return (siteSelect?.value || '').trim();
    }

    function applyCommandResult(command, statusData) {
        if (statusData.status === 'completed') {
            if (command === 'scan_open_closed' && Array.isArray(statusData.result?.discovered)) {
                repopulateSiteDropdown(statusData.result.discovered);
                showBanner(`Scan complete: ${statusData.result.openCount} open, ${statusData.result.closedCount} closed (${statusData.result.recordCount} cookie metadata records).`, false);
            } else if (command === 'inspect_site' && statusData.result) {
                updateSummaryFromSite(statusData.result);
                showBanner(`Inspected ${statusData.result.origin}: ${statusData.result.overallAssessment} (${statusData.result.confidence} ${statusData.result.confidenceScore}%).`, false);
            } else if (command === 'save_session' && statusData.result) {
                showBanner(`Saved session "${statusData.result.label}" for ${statusData.result.origin} (${statusData.result.cookieCount} cookies saved locally on device).`, false);
            }
            return true;
        }
        if (statusData.status === 'failed') {
            showBanner(statusData.errorMessage || 'Device failed to execute command.', true);
            return true;
        }
        return false;
    }

    async function queueCommand(command, extraPayload) {
        const deviceId = deviceSelect?.value;
        if (!deviceId) return;

        const buttons = [
            document.getElementById('btn-remote-inspect'),
            document.getElementById('btn-remote-save'),
            document.getElementById('btn-remote-scan'),
        ];
        buttons.forEach((b) => { if (b) b.disabled = true; });
        showBanner('Running action on device…', false);

        try {
            const storeUrl = @json(route('moderator.devices.commands.store', ['device' => '__DEV__'])).replace('__DEV__', encodeURIComponent(deviceId));
            const resp = await fetch(storeUrl, {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                    'Accept': 'application/json',
                    'X-CSRF-TOKEN': csrfToken,
                },
                body: JSON.stringify({ command, ...extraPayload }),
            });
            const data = await resp.json();
            if (!resp.ok) {
                throw new Error(data?.message || 'Failed to run command.');
            }

            if (applyCommandResult(command, data)) {
                buttons.forEach((b) => { if (b) b.disabled = false; });
                return;
            }

            const commandId = data.commandId;
            const pollUrl = @json(route('moderator.commands.show', ['command' => '__CMD__'])).replace('__CMD__', encodeURIComponent(commandId));

            const timer = setInterval(async () => {
                try {
                    const statusResp = await fetch(pollUrl, { headers: { 'Accept': 'application/json' } });
                    const statusData = await statusResp.json();
                    if (applyCommandResult(command, statusData)) {
                        clearInterval(timer);
                        buttons.forEach((b) => { if (b) b.disabled = false; });
                    }
                } catch {
                    // keep polling
                }
            }, 500);
        } catch (err) {
            buttons.forEach((b) => { if (b) b.disabled = false; });
            showBanner(err.message, true);
        }
    }

    document.getElementById('btn-remote-inspect')?.addEventListener('click', () => {
        queueCommand('inspect_site', { origin: getSelectedOrigin() || null });
    });

    document.getElementById('btn-remote-save')?.addEventListener('click', () => {
        queueCommand('save_session', {
            origin: getSelectedOrigin() || null,
            label: (sessionLabelInput?.value || '').trim() || null,
        });
    });

    document.getElementById('btn-remote-scan')?.addEventListener('click', () => {
        queueCommand('scan_open_closed', {});
    });
})();
</script>
@endpush
