<!doctype html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>@yield('title', 'Moderator · SessionVault')</title>
    <style>
        :root { color-scheme: dark; font-family: system-ui, sans-serif; background: #0b0c0e; color: #eceff4; }
        * { box-sizing: border-box; }
        body { margin: 0; min-height: 100vh; display: flex; }
        .sidebar {
            width: 250px;
            flex-shrink: 0;
            background: #111317;
            border-right: 1px solid #232732;
            display: flex;
            flex-direction: column;
            justify-content: space-between;
            padding: 20px 14px;
            position: sticky;
            top: 0;
            height: 100vh;
        }
        .brand { padding: 4px 10px 18px; border-bottom: 1px solid #232732; margin-bottom: 14px; }
        .brand h1 { margin: 0; font-size: 17px; }
        .brand .muted { margin-top: 4px; font-size: 12px; color: #9aa3b2; word-break: break-all; }
        .nav { display: flex; flex-direction: column; gap: 6px; }
        .nav-link {
            display: flex;
            align-items: center;
            justify-content: space-between;
            padding: 10px 12px;
            border-radius: 6px;
            color: #c9d1d9;
            text-decoration: none;
            font-size: 14px;
            border: 1px solid transparent;
        }
        .nav-link:hover { background: #181c23; color: #ffffff; }
        .nav-link.active { background: #1b2230; color: #ffffff; border-color: #388bfd; font-weight: 600; }
        .sidebar-footer { padding-top: 14px; border-top: 1px solid #232732; }
        .logout-btn {
            width: 100%;
            padding: 10px 12px;
            border: 1px solid #5a272b;
            border-radius: 6px;
            background: #1b1518;
            color: #f85149;
            font: inherit;
            font-size: 14px;
            cursor: pointer;
            text-align: left;
        }
        .logout-btn:hover { background: #2a181b; }
        .content { flex: 1; min-width: 0; padding: 24px 28px; }
        .page-header { display: flex; align-items: center; justify-content: space-between; gap: 16px; margin-bottom: 18px; flex-wrap: wrap; }
        .page-header h2 { margin: 0; font-size: 20px; }
        .muted { color: #9aa3b2; font-size: 13px; }
        .card, .stat { border: 1px solid #232732; border-radius: 8px; background: #111317; padding: 16px; }
        .stats { display: grid; grid-template-columns: repeat(6, minmax(0, 1fr)); gap: 12px; margin: 16px 0 20px; }
        .stat span { display: block; color: #9aa3b2; font-size: 12px; }
        .stat strong { display: block; margin-top: 6px; font-size: 23px; }
        .toolbar { display: flex; justify-content: space-between; align-items: center; gap: 12px; margin-bottom: 12px; flex-wrap: wrap; }
        form.search, form.inline-form { display: flex; gap: 8px; align-items: center; flex-wrap: wrap; }
        input, select { padding: 8px 10px; border: 1px solid #323846; border-radius: 6px; background: #0b0c0e; color: #eceff4; font: inherit; font-size: 13px; }
        input.compact { min-width: 140px; padding: 5px 8px; font-size: 12px; }
        button, .button { display: inline-block; padding: 8px 12px; border: 1px solid #323846; border-radius: 6px; background: #1b1f27; color: #eceff4; font: inherit; font-size: 13px; cursor: pointer; text-decoration: none; }
        button.primary, .button.primary { background: #238636; border-color: #2ea043; color: #ffffff; font-weight: 600; }
        button.compact, .button.compact { padding: 5px 9px; font-size: 12px; }
        button.danger { border-color: #5a272b; color: #f85149; }
        .filter-tabs { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; }
        .filter-tab { padding: 6px 10px; border: 1px solid #323846; border-radius: 6px; color: #9aa3b2; text-decoration: none; font-size: 12px; }
        .filter-tab.active { background: #1b1f27; color: #eceff4; border-color: #58a6ff; }
        table { width: 100%; border-collapse: collapse; font-size: 12px; }
        th, td { padding: 10px 8px; border-bottom: 1px solid #232732; text-align: left; vertical-align: middle; white-space: nowrap; }
        th { color: #9aa3b2; font-size: 10px; text-transform: uppercase; }
        .table-wrap { overflow-x: auto; }
        .pill { display: inline-block; margin: 2px; padding: 3px 7px; border-radius: 4px; background: #222638; }
        .status-badge { display: inline-flex; align-items: center; gap: 6px; padding: 3px 8px; border-radius: 999px; font-size: 12px; font-weight: 600; }
        .status-badge.online { background: rgba(63, 185, 80, 0.14); color: #3fb950; border: 1px solid rgba(63, 185, 80, 0.35); }
        .status-badge.offline { background: rgba(210, 153, 34, 0.12); color: #d29922; border: 1px solid rgba(210, 153, 34, 0.3); }
        .dot { width: 7px; height: 7px; border-radius: 50%; background: currentColor; }
        .pagination { margin-top: 16px; }
        .pagination nav { display: flex; justify-content: space-between; }
        .warning { margin: 0 0 16px; padding: 12px; border: 1px solid #d29922; border-radius: 6px; color: #d29922; font-size: 13px; }
        .notice { margin: 0 0 16px; padding: 12px; border: 1px solid #2ea043; border-radius: 6px; color: #3fb950; font-size: 13px; }
        .error-box { margin: 0 0 16px; padding: 12px; border: 1px solid #f85149; border-radius: 6px; color: #f85149; font-size: 13px; }
        .online { color: #3fb950; }
        .offline { color: #d29922; }
        .format-grid { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 12px; margin: 12px 0 18px; }
        .format-option {
            display: flex;
            flex-direction: column;
            gap: 6px;
            padding: 14px;
            border: 1px solid #323846;
            border-radius: 8px;
            background: #0b0c0e;
            cursor: pointer;
        }
        .format-option:has(input:checked) { border-color: #388bfd; background: #141b26; }
        .format-option-head { display: flex; align-items: center; gap: 8px; font-weight: 600; font-size: 14px; }
        .form-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 14px; margin-bottom: 18px; }
        .field { display: flex; flex-direction: column; gap: 6px; }
        .field label { font-size: 13px; font-weight: 600; }
        @media (max-width: 1100px) { .stats { grid-template-columns: repeat(3, minmax(0, 1fr)); } }
        @media (max-width: 820px) {
            body { flex-direction: column; }
            .sidebar { width: 100%; height: auto; position: static; border-right: 0; border-bottom: 1px solid #232732; }
            .nav { flex-direction: row; flex-wrap: wrap; }
            .format-grid, .form-grid { grid-template-columns: 1fr; }
            .stats { grid-template-columns: repeat(2, minmax(0, 1fr)); }
        }
    </style>
</head>
<body>
<aside class="sidebar">
    <div>
        <div class="brand">
            <h1>SessionVault</h1>
            <div class="muted">{{ session('moderator_email') }}</div>
        </div>
        <nav class="nav" aria-label="Admin navigation">
            <a class="nav-link {{ request()->routeIs('moderator.dashboard') ? 'active' : '' }}" href="{{ route('moderator.dashboard') }}">
                <span>Dashboard</span>
            </a>
            <a class="nav-link {{ request()->routeIs('moderator.generate') ? 'active' : '' }}" href="{{ route('moderator.generate') }}">
                <span>Generate Chrome Extension</span>
            </a>
            <a class="nav-link {{ request()->routeIs('moderator.devices') ? 'active' : '' }}" href="{{ route('moderator.devices') }}">
                <span>All Devices</span>
            </a>
            <a class="nav-link {{ request()->routeIs('moderator.operations') ? 'active' : '' }}" href="{{ route('moderator.operations') }}">
                <span>Site &amp; Session Control</span>
            </a>
            <a class="nav-link {{ request()->routeIs('moderator.console') ? 'active' : '' }}" href="{{ route('moderator.console') }}">
                <span>Device Dashboard</span>
            </a>
        </nav>
    </div>
    <div class="sidebar-footer">
        <form method="post" action="{{ route('moderator.logout') }}">
            @csrf
            <button type="submit" class="logout-btn">Logout</button>
        </form>
    </div>
</aside>

<main class="content">
    @if (session('status'))
        <div class="notice">{{ session('status') }}</div>
    @endif
    @if ($errors->any())
        <div class="error-box">{{ $errors->first() }}</div>
    @endif
    @yield('content')
</main>
@stack('scripts')
</body>
</html>
