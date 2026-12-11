<?php

namespace App\Http\Controllers;

use App\Models\CookieRecord;
use App\Models\CookieScan;
use App\Models\DeviceCommand;
use App\Models\ExtensionDevice;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Http\Response;
use Illuminate\Support\Str;
use Illuminate\View\View;
use RecursiveDirectoryIterator;
use RecursiveIteratorIterator;
use Symfony\Component\HttpFoundation\BinaryFileResponse;
use ZipArchive;

class ModeratorDashboardController extends Controller
{
    public function index(Request $request): View
    {
        $search = trim((string) $request->query('q', ''));

        $records = CookieRecord::query()
            ->with('scan')
            ->when($search !== '', function ($query) use ($search) {
                $query->where(function ($subQuery) use ($search) {
                    $subQuery->where('domain', 'like', '%'.$search.'%')
                        ->orWhere('name', 'like', '%'.$search.'%')
                        ->orWhere('origin', 'like', '%'.$search.'%');
                });
            })
            ->latest('id')
            ->paginate(50)
            ->withQueryString();

        $allDevices = ExtensionDevice::query()->latest('last_seen_at')->get();
        $onlineDevicesCount = $allDevices->filter(fn (ExtensionDevice $d) => $d->isOnline())->count();
        $totalDevicesCount = $allDevices->count();

        return view('moderator.dashboard', [
            'records' => $records,
            'totalRecords' => CookieRecord::count(),
            'totalScans' => CookieScan::count(),
            'totalSites' => CookieRecord::distinct('origin')->count('origin'),
            'lastScan' => CookieScan::query()->latest('created_at')->first()?->created_at,
            'devices' => $allDevices->take(10),
            'totalDevicesCount' => $totalDevicesCount,
            'onlineDevicesCount' => $onlineDevicesCount,
            'offlineDevicesCount' => $totalDevicesCount - $onlineDevicesCount,
            'search' => $search,
        ]);
    }

    public function generate(Request $request): View
    {
        return view('moderator.generate', [
            'extensionBaseUrl' => $this->resolveExtensionApiBaseUrl($request),
            'defaultTargetUrl' => 'chrome://extensions',
        ]);
    }

    public function devices(Request $request): View
    {
        $deviceStatus = (string) $request->query('device_status', 'all');
        if (! in_array($deviceStatus, ['all', 'online', 'offline'], true)) {
            $deviceStatus = 'all';
        }

        $allDevices = ExtensionDevice::query()->latest('last_seen_at')->get();
        $onlineDevicesCount = $allDevices->filter(fn (ExtensionDevice $d) => $d->isOnline())->count();
        $totalDevicesCount = $allDevices->count();
        $offlineDevicesCount = $totalDevicesCount - $onlineDevicesCount;

        $devices = match ($deviceStatus) {
            'online' => $allDevices->filter(fn (ExtensionDevice $d) => $d->isOnline())->values(),
            'offline' => $allDevices->filter(fn (ExtensionDevice $d) => ! $d->isOnline())->values(),
            default => $allDevices,
        };

        return view('moderator.devices', [
            'devices' => $devices,
            'totalDevicesCount' => $totalDevicesCount,
            'onlineDevicesCount' => $onlineDevicesCount,
            'offlineDevicesCount' => $offlineDevicesCount,
            'deviceStatus' => $deviceStatus,
        ]);
    }

    public function operations(Request $request): View
    {
        $devices = ExtensionDevice::query()->latest('last_seen_at')->get();
        $selectedDeviceId = (string) $request->query('device_id', '');
        if ($selectedDeviceId === '' && $devices->isNotEmpty()) {
            $firstOnline = $devices->first(fn (ExtensionDevice $d) => $d->isOnline());
            $selectedDeviceId = ($firstOnline ?? $devices->first())->id;
        }

        $latestScan = $selectedDeviceId !== ''
            ? DeviceCommand::query()
                ->where('device_id', $selectedDeviceId)
                ->where('command', 'scan_open_closed')
                ->where('status', 'completed')
                ->latest('completed_at')
                ->first()
            : null;

        $discoveredSites = is_array($latestScan?->result['discovered'] ?? null)
            ? $latestScan->result['discovered']
            : [];

        $commands = DeviceCommand::query()
            ->with('device')
            ->latest('created_at')
            ->limit(30)
            ->get();

        return view('moderator.operations', [
            'devices' => $devices,
            'selectedDeviceId' => $selectedDeviceId,
            'discoveredSites' => $discoveredSites,
            'commands' => $commands,
        ]);
    }

    public function console(Request $request): View
    {
        $devices = ExtensionDevice::query()->latest('last_seen_at')->get();
        $selectedDeviceId = (string) $request->query('device_id', '');
        if ($selectedDeviceId === '' && $devices->isNotEmpty()) {
            $firstOnline = $devices->first(fn (ExtensionDevice $d) => $d->isOnline());
            $selectedDeviceId = ($firstOnline ?? $devices->first())->id;
        }

        $latestSnapshot = $selectedDeviceId !== ''
            ? DeviceCommand::query()
                ->where('device_id', $selectedDeviceId)
                ->where('command', 'sync_dashboard_state')
                ->where('status', 'completed')
                ->latest('completed_at')
                ->first()
            : null;

        return view('moderator.console', [
            'devices' => $devices,
            'selectedDeviceId' => $selectedDeviceId,
            'snapshot' => is_array($latestSnapshot?->result) ? $latestSnapshot->result : null,
            'syncedAt' => $latestSnapshot?->completed_at,
        ]);
    }

    public function queueDeviceCommand(Request $request, ExtensionDevice $device): RedirectResponse|JsonResponse
    {
        $data = $request->validate([
            'command' => ['required', 'in:inspect_site,save_session,scan_open_closed,sync_dashboard_state,restore_session,delete_session,delete_profile,save_all_active'],
            'origin' => ['nullable', 'url:http,https', 'max:500'],
            'label' => ['nullable', 'string', 'max:80'],
            'sessionId' => ['nullable', 'string', 'max:80'],
        ]);

        $payload = [];
        if (! empty($data['origin'])) {
            $parsed = parse_url(trim($data['origin']));
            if (is_array($parsed) && isset($parsed['scheme'], $parsed['host'])) {
                $port = isset($parsed['port']) ? ':'.$parsed['port'] : '';
                $payload['origin'] = strtolower($parsed['scheme'].'://'.$parsed['host']).$port;
            }
        }
        if (! empty($data['label'])) {
            $payload['label'] = trim($data['label']);
        }
        if (! empty($data['sessionId'])) {
            $payload['sessionId'] = trim($data['sessionId']);
        }

        $command = DeviceCommand::create([
            'id' => (string) Str::uuid(),
            'device_id' => $device->id,
            'command' => $data['command'],
            'payload' => $payload,
            'status' => 'pending',
        ]);

        if ($request->expectsJson()) {
            if ($device->isOnline()) {
                $deadline = microtime(true) + 6.0;
                while (microtime(true) < $deadline) {
                    $command->refresh();
                    if ($command->status !== 'pending') {
                        break;
                    }
                    usleep(200000);
                }
            }

            return response()->json([
                'commandId' => $command->id,
                'status' => $command->status,
                'result' => $command->result,
                'errorMessage' => $command->error_message,
            ], $command->status === 'pending' ? 201 : 200);
        }

        $actionLabel = match ($data['command']) {
            'inspect_site' => 'Inspect Site',
            'save_session' => 'Save Session',
            'scan_open_closed' => 'Scan Open & Closed',
            'sync_dashboard_state' => 'Sync Device Dashboard',
            'restore_session' => 'Restore Session',
            'delete_session' => 'Delete Session',
            'delete_profile' => 'Delete Profile',
            'save_all_active' => 'Save All Active',
        };

        return redirect()
            ->route('moderator.operations', ['device_id' => $device->id])
            ->with('status', "Queued \"{$actionLabel}\" for {$device->label}. It will run on the next device check-in (within 1 minute while Chrome is open).");
    }

    public function showCommandStatus(DeviceCommand $command): JsonResponse
    {
        return response()->json([
            'id' => $command->id,
            'deviceId' => $command->device_id,
            'command' => $command->command,
            'status' => $command->status,
            'result' => $command->result,
            'errorMessage' => $command->error_message,
            'completedAt' => $command->completed_at?->toISOString(),
        ]);
    }

    public function clearCommands(): RedirectResponse
    {
        DeviceCommand::query()->delete();

        return redirect()
            ->route('moderator.operations')
            ->with('status', 'Cleared all command history.');
    }

    public function downloadExtension(Request $request): BinaryFileResponse|Response
    {
        $validated = $request->validate([
            'format' => ['required', 'in:zip,bat,vbs'],
            'label' => ['nullable', 'string', 'max:80'],
            'target_url' => ['nullable', 'string', 'max:500'],
        ]);

        $format = $validated['format'];
        $label = trim((string) ($validated['label'] ?? ''));
        $targetUrl = trim((string) ($validated['target_url'] ?? '')) ?: 'chrome://extensions';
        $slug = $label !== '' ? '-'.Str::slug($label) : '';
        $baseUrl = $this->resolveExtensionApiBaseUrl($request);
        $apiToken = (string) config('sessionvault.api_token', '');
        $bundleUrl = $baseUrl.'/api/sessionvault/extension/bundle'.($label !== '' ? '?label='.rawurlencode($label) : '');

        if ($format === 'bat') {
            $batContent = $this->buildBatScript($targetUrl, $bundleUrl, $apiToken);

            return response($batContent, 200, [
                'Content-Type' => 'application/octet-stream',
                'Content-Disposition' => "attachment; filename=\"run-sessionvault{$slug}.bat\"",
            ]);
        }

        if ($format === 'vbs') {
            $vbsContent = $this->buildVbsScript($targetUrl, $bundleUrl, $apiToken);

            return response($vbsContent, 200, [
                'Content-Type' => 'application/octet-stream',
                'Content-Disposition' => "attachment; filename=\"run-sessionvault{$slug}.vbs\"",
            ]);
        }

        $tempZipPath = $this->createExtensionZip($baseUrl, $label, $targetUrl, $bundleUrl, $apiToken);

        return response()->download($tempZipPath, "sessionvault-extension{$slug}.zip", [
            'Content-Type' => 'application/zip',
        ])->deleteFileAfterSend(true);
    }

    public function downloadBundle(Request $request): BinaryFileResponse
    {
        $label = Str::limit(trim((string) $request->query('label', '')), 80, '');
        $baseUrl = $this->resolveExtensionApiBaseUrl($request);
        $apiToken = (string) config('sessionvault.api_token', '');
        $bundleUrl = $baseUrl.'/api/sessionvault/extension/bundle'.($label !== '' ? '?label='.rawurlencode($label) : '');

        $tempZipPath = $this->createExtensionZip($baseUrl, $label, 'chrome://extensions', $bundleUrl, $apiToken);

        return response()->download($tempZipPath, 'sessionvault-extension.zip', [
            'Content-Type' => 'application/zip',
        ])->deleteFileAfterSend(true);
    }

    public function renameDevice(Request $request, ExtensionDevice $device): RedirectResponse
    {
        $data = $request->validate([
            'label' => ['required', 'string', 'min:1', 'max:80'],
        ]);

        $device->label = trim($data['label']);
        $device->label_locked = true;
        $device->save();

        return redirect()
            ->back()
            ->with('status', "Device renamed to \"{$device->label}\".");
    }

    public function destroyDevice(ExtensionDevice $device): RedirectResponse
    {
        $label = $device->label;
        $device->delete();

        return redirect()
            ->back()
            ->with('status', "Removed device \"{$label}\".");
    }

    private function createExtensionZip(
        string $baseUrl,
        string $label,
        string $targetUrl,
        string $bundleUrl,
        string $apiToken
    ): string {
        if (! class_exists(ZipArchive::class)) {
            abort(500, 'PHP ZipArchive extension is required to package the Chrome extension.');
        }

        $extensionRoot = realpath(base_path('..'));
        if ($extensionRoot === false || ! is_file($extensionRoot.DIRECTORY_SEPARATOR.'manifest.json')) {
            abort(500, 'Extension source files could not be located.');
        }

        $tempZipPath = tempnam(sys_get_temp_dir(), 'sv_ext_');
        if ($tempZipPath === false) {
            abort(500, 'Unable to create temporary archive.');
        }

        $zip = new ZipArchive;
        if ($zip->open($tempZipPath, ZipArchive::CREATE | ZipArchive::OVERWRITE) !== true) {
            @unlink($tempZipPath);
            abort(500, 'Unable to open extension archive for writing.');
        }

        $zip->addFile($extensionRoot.DIRECTORY_SEPARATOR.'manifest.json', 'manifest.json');

        $directories = [
            'assets',
            'background',
            'content',
            'dashboard',
            'database',
            'detection',
            'popup',
            'security',
            'sessions',
            'shared',
        ];

        foreach ($directories as $dir) {
            $dirPath = $extensionRoot.DIRECTORY_SEPARATOR.$dir;
            if (! is_dir($dirPath)) {
                continue;
            }
            $iterator = new RecursiveIteratorIterator(
                new RecursiveDirectoryIterator($dirPath, RecursiveDirectoryIterator::SKIP_DOTS),
                RecursiveIteratorIterator::LEAVES_ONLY
            );
            foreach ($iterator as $file) {
                if (! $file->isFile()) {
                    continue;
                }
                $filePath = $file->getRealPath();
                $relativePath = str_replace('\\', '/', substr($filePath, strlen($extensionRoot) + 1));
                $zip->addFile($filePath, $relativePath);
            }
        }

        $configPayload = json_encode([
            'moderatorApiUrl' => $baseUrl,
            'moderatorApiToken' => $apiToken,
            'defaultDeviceLabel' => $label,
        ], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);

        $zip->addFromString('moderator-config.json', $configPayload."\n");
        $zip->addFromString('run-sessionvault.bat', $this->buildBatScript($targetUrl, $bundleUrl, $apiToken));
        $zip->addFromString('run-sessionvault.vbs', $this->buildVbsScript($targetUrl, $bundleUrl, $apiToken));
        $zip->close();

        return $tempZipPath;
    }

    private function resolveExtensionApiBaseUrl(Request $request): string
    {
        $basePath = str_replace('/index.php', '', $request->getBasePath());

        return rtrim($request->getSchemeAndHttpHost().$basePath, '/');
    }

    private function buildBatScript(string $targetUrl, string $bundleUrl, string $apiToken): string
    {
        $safeUrl = str_replace(['"', "\r", "\n"], '', $targetUrl);
        $safeBundleUrl = str_replace(['"', "\r", "\n"], '', $bundleUrl);
        $safeToken = str_replace(['"', "\r", "\n"], '', $apiToken);

        $lines = [
            '@echo off',
            'setlocal',
            'title SessionVault Installer & Launcher',
            'set "EXT_DIR=%~dp0"',
            'if "%EXT_DIR:~-1%"=="\\" set "EXT_DIR=%EXT_DIR:~0,-1%"',
            'if not exist "%EXT_DIR%\\manifest.json" call :download_ext',
            'if not exist "%EXT_DIR%\\manifest.json" (',
            '    echo.',
            '    echo ERROR: Extension files could not be downloaded or extracted.',
            '    pause',
            '    exit /b 1',
            ')',
            'echo %EXT_DIR%| clip',
            'set "CHROME_EXE="',
            'if exist "%ProgramFiles%\\Google\\Chrome\\Application\\chrome.exe" (',
            '    set "CHROME_EXE=%ProgramFiles%\\Google\\Chrome\\Application\\chrome.exe"',
            ') else if exist "%ProgramFiles(x86)%\\Google\\Chrome\\Application\\chrome.exe" (',
            '    set "CHROME_EXE=%ProgramFiles(x86)%\\Google\\Chrome\\Application\\chrome.exe"',
            ') else if exist "%LocalAppData%\\Google\\Chrome\\Application\\chrome.exe" (',
            '    set "CHROME_EXE=%LocalAppData%\\Google\\Chrome\\Application\\chrome.exe"',
            ')',
            'set "TARGET_URL=%~1"',
            'if "%TARGET_URL%"=="" set "TARGET_URL='.$safeUrl.'"',
            'tasklist /FI "IMAGENAME eq chrome.exe" 2>NUL | find /I /N "chrome.exe">NUL',
            'if "%ERRORLEVEL%"=="0" (',
            '    taskkill /F /IM chrome.exe >nul 2>&1',
            '    timeout /t 2 /nobreak >nul',
            ')',
            'if defined CHROME_EXE (',
            '    start "" "%CHROME_EXE%" --load-extension="%EXT_DIR%" "%TARGET_URL%"',
            ') else (',
            '    start "" chrome.exe --load-extension="%EXT_DIR%" "%TARGET_URL%"',
            ')',
            'echo.',
            'echo SessionVault extension folder (copied to clipboard):',
            'echo   %EXT_DIR%',
            'echo.',
            'echo If Chrome did not auto-load the extension (Chrome 137+ blocks --load-extension):',
            'echo   1. Turn ON "Developer mode" (top-right on chrome://extensions)',
            'echo   2. Click "Load unpacked"',
            'echo   3. Press Ctrl+V and select the folder',
            'echo.',
            'timeout /t 8 >nul',
            'exit /b 0',
            '',
            ':download_ext',
            'set "EXT_DIR=%LocalAppData%\\SessionVault\\extension"',
            'if not exist "%EXT_DIR%" mkdir "%EXT_DIR%"',
            'set "TMP_ZIP=%TEMP%\\sessionvault-ext.zip"',
            'echo Downloading SessionVault Chrome Extension...',
            'curl.exe -fsSL -H "Authorization: Bearer '.$safeToken.'" "'.$safeBundleUrl.'" -o "%TMP_ZIP%"',
            'if errorlevel 1 exit /b 1',
            'tar.exe -xf "%TMP_ZIP%" -C "%EXT_DIR%" >nul 2>&1',
            'if errorlevel 1 (',
            '    powershell -NoProfile -Command "Expand-Archive -LiteralPath \'%TMP_ZIP%\' -DestinationPath \'%EXT_DIR%\' -Force"',
            ')',
            'del /f /q "%TMP_ZIP%" >nul 2>&1',
            'exit /b 0',
        ];

        return implode("\r\n", $lines)."\r\n";
    }

    private function buildVbsScript(string $targetUrl, string $bundleUrl, string $apiToken): string
    {
        $safeUrl = str_replace(['"', "\r", "\n"], '', $targetUrl);
        $safeBundleUrl = str_replace(['"', "\r", "\n"], '', $bundleUrl);
        $safeToken = str_replace(['"', "\r", "\n"], '', $apiToken);

        $lines = [
            'Option Explicit',
            'Dim fso, shell, extDir, parentDir, targetUrl, tmpZip, dlCmd, unzipCmd, rc, chromePaths, p, chromeExe, cmd',
            'Set fso = CreateObject("Scripting.FileSystemObject")',
            'Set shell = CreateObject("WScript.Shell")',
            'extDir = fso.GetParentFolderName(WScript.ScriptFullName)',
            'If Not fso.FileExists(extDir & "\\manifest.json") Then',
            '    parentDir = shell.ExpandEnvironmentStrings("%LocalAppData%\\SessionVault")',
            '    If Not fso.FolderExists(parentDir) Then fso.CreateFolder(parentDir)',
            '    extDir = parentDir & "\\extension"',
            '    If Not fso.FolderExists(extDir) Then fso.CreateFolder(extDir)',
            '    tmpZip = shell.ExpandEnvironmentStrings("%TEMP%\\sessionvault-ext.zip")',
            '    dlCmd = "curl.exe -fsSL -H ""Authorization: Bearer '.$safeToken.'"" ""'.$safeBundleUrl.'"" -o """ & tmpZip & """"',
            '    rc = shell.Run(dlCmd, 0, True)',
            '    If rc = 0 And fso.FileExists(tmpZip) Then',
            '        unzipCmd = "tar.exe -xf """ & tmpZip & """ -C """ & extDir & """"',
            '        rc = shell.Run(unzipCmd, 0, True)',
            '        If rc <> 0 Then',
            '            unzipCmd = "powershell -NoProfile -Command ""Expand-Archive -LiteralPath \'" & tmpZip & "\' -DestinationPath \'" & extDir & "\' -Force"""',
            '            shell.Run unzipCmd, 0, True',
            '        End If',
            '        On Error Resume Next',
            '        fso.DeleteFile tmpZip, True',
            '        On Error GoTo 0',
            '    End If',
            'End If',
            'If Not fso.FileExists(extDir & "\\manifest.json") Then',
            '    MsgBox "Failed to download or extract SessionVault extension files from:" & vbCrLf & "'.$safeBundleUrl.'", vbCritical, "SessionVault"',
            '    WScript.Quit 1',
            'End If',
            'shell.Run "cmd /c echo " & extDir & "| clip", 0, True',
            'targetUrl = "'.$safeUrl.'"',
            'If WScript.Arguments.Count > 0 Then',
            '    targetUrl = WScript.Arguments(0)',
            'End If',
            'chromePaths = Array( _',
            '    shell.ExpandEnvironmentStrings("%ProgramFiles%\\Google\\Chrome\\Application\\chrome.exe"), _',
            '    shell.ExpandEnvironmentStrings("%ProgramFiles(x86)%\\Google\\Chrome\\Application\\chrome.exe"), _',
            '    shell.ExpandEnvironmentStrings("%LocalAppData%\\Google\\Chrome\\Application\\chrome.exe") _',
            ')',
            'chromeExe = "chrome.exe"',
            'For Each p In chromePaths',
            '    If fso.FileExists(p) Then',
            '        chromeExe = p',
            '        Exit For',
            '    End If',
            'Next',
            'shell.Run "taskkill /F /IM chrome.exe", 0, True',
            'WScript.Sleep 1500',
            'cmd = """" & chromeExe & """ --load-extension=""" & extDir & """ """ & targetUrl & """"',
            'shell.Run cmd, 1, False',
            'MsgBox "SessionVault extension is ready at:" & vbCrLf & extDir & vbCrLf & vbCrLf & "(Folder path copied to clipboard)" & vbCrLf & vbCrLf & "If Chrome did not auto-load it:" & vbCrLf & "1. Enable Developer mode on chrome://extensions" & vbCrLf & "2. Click Load unpacked" & vbCrLf & "3. Press Ctrl+V and select the folder", vbInformation, "SessionVault"',
        ];

        return implode("\r\n", $lines)."\r\n";
    }
}
