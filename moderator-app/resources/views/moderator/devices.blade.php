@extends('moderator.layout')

@section('title', 'All Devices · SessionVault Moderator')

@section('content')
    <div class="page-header">
        <div>
            <h2>All Devices</h2>
            <div class="muted">Live view of every Chrome installation. Devices seen within the last 3 minutes are <strong>Online</strong>.</div>
        </div>
        <div class="filter-tabs">
            <a class="filter-tab {{ $deviceStatus === 'all' ? 'active' : '' }}" href="{{ route('moderator.devices', ['device_status' => 'all']) }}">All ({{ $totalDevicesCount }})</a>
            <a class="filter-tab {{ $deviceStatus === 'online' ? 'active' : '' }}" href="{{ route('moderator.devices', ['device_status' => 'online']) }}">Online ({{ $onlineDevicesCount }})</a>
            <a class="filter-tab {{ $deviceStatus === 'offline' ? 'active' : '' }}" href="{{ route('moderator.devices', ['device_status' => 'offline']) }}">Offline ({{ $offlineDevicesCount }})</a>
            <a class="button compact" href="{{ route('moderator.devices', ['device_status' => $deviceStatus]) }}">Refresh</a>
        </div>
    </div>

    <section class="card">
        <div class="table-wrap">
            <table>
                <thead><tr><th>Device label</th><th>Status</th><th>Extension version</th><th>Last seen</th><th>Actions</th></tr></thead>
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
                        <td>
                            <div class="inline-form">
                                <form class="inline-form" method="post" action="{{ route('moderator.devices.rename', $device) }}">
                                    @csrf
                                    <input class="compact" type="text" name="label" value="{{ $device->label }}" maxlength="80" aria-label="Rename {{ $device->label }}">
                                    <button type="submit" class="compact">Rename</button>
                                </form>
                                <form method="post" action="{{ route('moderator.devices.destroy', $device) }}">
                                    @csrf
                                    @method('DELETE')
                                    <button type="submit" class="compact danger">Remove</button>
                                </form>
                                <a class="button compact" href="{{ route('moderator.operations', ['device_id' => $device->id]) }}">Run Action</a>
                                <a class="button compact" href="{{ route('moderator.console', ['device_id' => $device->id]) }}">Dashboard</a>
                            </div>
                        </td>
                    </tr>
                @empty
                    <tr><td colspan="5" class="muted">No matching extension installations yet. Go to <a href="{{ route('moderator.generate') }}" style="color:#58a6ff">Generate Chrome Extension</a> to package and install it.</td></tr>
                @endforelse
                </tbody>
            </table>
        </div>
    </section>
@endsection

@push('scripts')
<script>
    setInterval(function () {
        const active = document.activeElement;
        if (active && (active.tagName === 'INPUT' || active.tagName === 'TEXTAREA')) {
            return;
        }
        window.location.reload();
    }, 30000);
</script>
@endpush
