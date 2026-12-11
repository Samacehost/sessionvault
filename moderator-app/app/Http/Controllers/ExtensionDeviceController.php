<?php

namespace App\Http\Controllers;

use App\Models\DeviceCommand;
use App\Models\ExtensionDevice;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Validator;
use Illuminate\Validation\ValidationException;

class ExtensionDeviceController extends Controller
{
    public function heartbeat(Request $request): JsonResponse
    {
        if (array_diff(array_keys($request->all()), ['deviceId', 'label', 'extensionVersion'])) {
            throw ValidationException::withMessages([
                'payload' => 'Only deviceId, label, and extensionVersion are accepted.',
            ]);
        }

        $data = Validator::make($request->all(), [
            'deviceId' => ['required', 'uuid'],
            'label' => ['required', 'string', 'min:1', 'max:80'],
            'extensionVersion' => ['required', 'string', 'regex:/^\d{1,3}(?:\.\d{1,3}){1,3}$/'],
        ])->validate();

        $device = ExtensionDevice::query()->find($data['deviceId']);
        if (! $device) {
            $device = new ExtensionDevice(['id' => $data['deviceId']]);
        }
        $device->fill([
            'label' => $device->label_locked ? $device->label : $data['label'],
            'extension_version' => $data['extensionVersion'],
            'last_seen_at' => now(),
        ]);
        $device->save();

        $pendingCommands = DeviceCommand::query()
            ->where('device_id', $device->id)
            ->where('status', 'pending')
            ->orderBy('created_at')
            ->limit(10)
            ->get()
            ->map(static fn (DeviceCommand $cmd): array => [
                'id' => $cmd->id,
                'command' => $cmd->command,
                'payload' => $cmd->payload ?? [],
            ])
            ->values();

        return response()->json([
            'deviceId' => $device->id,
            'label' => $device->label,
            'lastSeenAt' => $device->last_seen_at->toISOString(),
            'pendingCommands' => $pendingCommands,
        ], 200);
    }

    public function poll(Request $request): JsonResponse
    {
        $data = Validator::make($request->query(), [
            'deviceId' => ['required', 'uuid'],
            'once' => ['nullable', 'boolean'],
        ])->validate();

        $device = ExtensionDevice::query()->find($data['deviceId']);
        if ($device && (! $device->last_seen_at || $device->last_seen_at->lessThan(now()->subSeconds(30)))) {
            $device->last_seen_at = now();
            $device->save();
        }

        $maxWaitSeconds = ! empty($data['once']) ? 0 : 15;
        $deadline = microtime(true) + $maxWaitSeconds;

        do {
            $pendingCommands = DeviceCommand::query()
                ->where('device_id', $data['deviceId'])
                ->where('status', 'pending')
                ->orderBy('created_at')
                ->limit(10)
                ->get()
                ->map(static fn (DeviceCommand $cmd): array => [
                    'id' => $cmd->id,
                    'command' => $cmd->command,
                    'payload' => $cmd->payload ?? [],
                ])
                ->values();

            if ($pendingCommands->isNotEmpty() || microtime(true) >= $deadline) {
                return response()->json([
                    'pendingCommands' => $pendingCommands,
                ], 200);
            }

            usleep(350000);
        } while (true);
    }

    public function reportCommandResult(Request $request, DeviceCommand $command): JsonResponse
    {
        $data = Validator::make($request->all(), [
            'deviceId' => ['required', 'uuid'],
            'status' => ['required', 'in:completed,failed'],
            'result' => ['nullable', 'array'],
            'errorMessage' => ['nullable', 'string', 'max:500'],
        ])->validate();

        if ($command->device_id !== $data['deviceId']) {
            return response()->json(['message' => 'Device mismatch.'], 403);
        }

        $result = $data['result'] ?? null;
        if (is_array($result)) {
            $forbiddenKeys = ['value', 'cookieValue', 'cookies', 'localStorage', 'sessionStorage', 'tokenValue'];
            foreach ($forbiddenKeys as $forbidden) {
                if (array_key_exists($forbidden, $result)) {
                    throw ValidationException::withMessages([
                        'result' => 'Raw cookie or storage values are not accepted.',
                    ]);
                }
            }
        }

        $command->fill([
            'status' => $data['status'],
            'result' => $result,
            'error_message' => $data['errorMessage'] ?? null,
            'completed_at' => now(),
        ]);
        $command->save();

        return response()->json([
            'commandId' => $command->id,
            'status' => $command->status,
        ], 200);
    }
}
