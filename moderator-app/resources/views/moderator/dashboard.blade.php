@extends('moderator.layout')

@section('title', 'Dashboard · SessionVault Moderator')

@section('content')
    <div class="page-header">
        <div>
            <h2>Dashboard</h2>
            <div class="muted">Overview of registered Chrome installations and collected cookie metadata.</div>
        </div>
        <a class="button primary" href="{{ route('moderator.generate') }}">Generate Chrome Extension</a>
    </div>

    <div class="warning">Metadata only: cookie values and browser-storage values are never uploaded or stored by this dashboard.</div>

    <section class="stats" aria-label="Dashboard summary">
        <div class="stat"><span>Installed devices</span><strong>{{ number_format($totalDevicesCount) }}</strong></div>
        <div class="stat"><span>Online devices</span><strong class="online">{{ number_format($onlineDevicesCount) }}</strong></div>
        <div class="stat"><span>Offline devices</span><strong class="offline">{{ number_format($offlineDevicesCount) }}</strong></div>
        <div class="stat"><span>Cookie metadata records</span><strong>{{ number_format($totalRecords) }}</strong></div>
        <div class="stat"><span>Scans received</span><strong>{{ number_format($totalScans) }}</strong></div>
        <div class="stat"><span>Sites represented</span><strong>{{ number_format($totalSites) }}</strong></div>
    </section>

    <section class="card" style="margin-bottom:20px">
        <div class="toolbar">
            <div>
                <h3 style="margin:0 0 4px; font-size:16px;">Recent Devices</h3>
                <div class="muted">Showing up to 10 most recently active installations. <a href="{{ route('moderator.devices') }}" style="color:#58a6ff">View all devices &rarr;</a></div>
            </div>
        </div>
        <div class="table-wrap">
            <table>
                <thead><tr><th>Device label</th><th>Status</th><th>Extension version</th><th>Last seen</th></tr></thead>
                <tbody>
                @forelse ($devices as $device)
                    @php($isOnline = $device->isOnline())
                    <tr>
                        <td><strong>{{ $device->label }}</strong></td>
                        <td>
                            <span class="status-badge {{ $isOnline ? 'online' : 'offline' }}">
                                <span class="dot"></span>
                                {{ $isOnline ? 'Online' : 'Offline' }}
                            </span>
                        </td>
                        <td>{{ $device->extension_version }}</td>
                        <td>{{ $device->last_seen_at->diffForHumans() }} ({{ $device->last_seen_at->format('M j, Y H:i:s') }})</td>
                    </tr>
                @empty
                    <tr><td colspan="4" class="muted">No extension installation has checked in yet.</td></tr>
                @endforelse
                </tbody>
            </table>
        </div>
    </section>

    <section class="card">
        <div class="toolbar">
            <div>
                <h3 style="margin:0 0 4px; font-size:16px;">Cookie Metadata</h3>
                <div class="muted">Most recent records first. Names and attributes only; no cookie values. Last scan: {{ $lastScan?->format('M j, Y H:i') ?? '—' }}.</div>
            </div>
            <form class="search" method="get" action="{{ route('moderator.dashboard') }}">
                <input type="search" name="q" value="{{ $search }}" placeholder="Filter domain, name, or origin" aria-label="Filter records">
                <button type="submit">Search</button>
            </form>
        </div>
        <div class="table-wrap">
            <table>
                <thead>
                <tr>
                    <th>Origin</th><th>Domain</th><th>Name</th><th>Category</th><th>Path</th>
                    <th>Flags</th><th>SameSite</th><th>Scope</th><th>Expires</th><th>Source</th><th>Scanned</th>
                </tr>
                </thead>
                <tbody>
                @forelse ($records as $record)
                    <tr>
                        <td>{{ $record->origin }}</td>
                        <td>{{ $record->domain }}</td>
                        <td>{{ $record->name }}</td>
                        <td>{{ str_replace('_', ' ', $record->category) }}</td>
                        <td>{{ $record->path }}</td>
                        <td>
                            @if ($record->host_only)<span class="pill">Host only</span>@endif
                            @if ($record->secure)<span class="pill">Secure</span>@endif
                            @if ($record->http_only)<span class="pill">HttpOnly</span>@endif
                        </td>
                        <td>{{ $record->same_site }}</td>
                        <td>{{ $record->is_session ? 'Session' : 'Persistent' }}</td>
                        <td>
                            @if ($record->is_session)
                                Session
                            @elseif ($record->expiration_date)
                                {{ date('M j, Y H:i', (int) $record->expiration_date) }}
                            @else
                                Not set
                            @endif
                        </td>
                        <td>{{ str_replace('_', ' ', $record->source) }}</td>
                        <td>{{ $record->scan?->created_at?->format('M j, H:i') }}</td>
                    </tr>
                @empty
                    <tr><td colspan="11" class="muted">No metadata has been received yet. Use Scan &amp; Send Metadata in the extension dashboard.</td></tr>
                @endforelse
                </tbody>
            </table>
        </div>
        <div class="pagination">{{ $records->links() }}</div>
    </section>
@endsection
