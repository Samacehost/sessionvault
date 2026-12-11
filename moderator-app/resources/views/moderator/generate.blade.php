@extends('moderator.layout')

@section('title', 'Generate Chrome Extension · SessionVault Moderator')

@section('content')
    <div class="page-header">
        <div>
            <h2>Generate Chrome Extension</h2>
            <div class="muted">Select the output format (<code>.zip</code>, <code>.bat</code>, or <code>.vbs</code>) before generating your download.</div>
        </div>
    </div>

    <section class="card">
        <form method="get" action="{{ route('moderator.extension.download') }}">
            <div style="margin-bottom:8px; font-weight:600; font-size:14px;">1. Select File Format <span class="offline">*</span></div>
            <div class="format-grid">
                <label class="format-option">
                    <div class="format-option-head">
                        <input type="radio" name="format" value="zip" required {{ old('format') === 'zip' ? 'checked' : '' }}>
                        <span>ZIP Archive (.zip)</span>
                    </div>
                    <div class="muted">Full Chrome extension package with <code>moderator-config.json</code>, <code>run-sessionvault.bat</code>, and <code>run-sessionvault.vbs</code> included.</div>
                </label>
                <label class="format-option">
                    <div class="format-option-head">
                        <input type="radio" name="format" value="bat" required {{ old('format') === 'bat' ? 'checked' : '' }}>
                        <span>Batch Launcher (.bat)</span>
                    </div>
                    <div class="muted">Windows batch script that restarts Chrome and loads the extension with your configured target URL.</div>
                </label>
                <label class="format-option">
                    <div class="format-option-head">
                        <input type="radio" name="format" value="vbs" required {{ old('format') === 'vbs' ? 'checked' : '' }}>
                        <span>VBScript Launcher (.vbs)</span>
                    </div>
                    <div class="muted">Silent Windows VBScript launcher that opens Chrome with SessionVault without showing a CMD window.</div>
                </label>
            </div>

            <div class="form-grid">
                <div class="field">
                    <label for="device-label">2. Device Label (Optional)</label>
                    <input id="device-label" type="text" name="label" maxlength="80" value="{{ old('label') }}" placeholder="e.g. PC 1 — leave blank for auto ID">
                    <span class="muted">Used in <code>moderator-config.json</code> inside ZIP downloads and in the downloaded filename.</span>
                </div>
                <div class="field">
                    <label for="target-url">3. Target Launch URL (Optional)</label>
                    <input id="target-url" type="text" name="target_url" maxlength="500" value="{{ old('target_url', $defaultTargetUrl) }}" placeholder="chrome://extensions">
                    <span class="muted">Page opened in Chrome when launching via <code>.bat</code> or <code>.vbs</code> (defaults to <code>chrome://extensions</code>).</span>
                </div>
            </div>

            <div class="muted" style="margin-bottom:14px">
                Pre-configured Moderator Server URL: <code>{{ $extensionBaseUrl }}</code>
            </div>

            <button type="submit" class="primary">Generate &amp; Download</button>
        </form>
    </section>

    <section class="card" style="margin-top:20px">
        <h3 style="margin:0 0 8px; font-size:15px;">How to Install on Any PC</h3>
        <ol class="muted" style="margin:0; padding-left:18px; line-height:1.7;">
            <li>Generate and download the <strong>ZIP Archive (.zip)</strong> above and extract it to a folder on the PC.</li>
            <li>Double-click <code>run-sessionvault.bat</code> (or <code>run-sessionvault.vbs</code> for silent launch), or load the folder manually in <code>chrome://extensions</code> &rarr; <strong>Developer mode</strong> &rarr; <strong>Load unpacked</strong>.</li>
            <li>The extension automatically connects to this Moderator Dashboard and appears under <strong>All Devices</strong> as <strong>Online</strong> whenever Chrome is open and connected to the internet.</li>
        </ol>
    </section>
@endsection
