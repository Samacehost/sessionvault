<?php

namespace App\Http\Controllers;

use App\Models\CookieRecord;
use App\Models\CookieScan;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Validation\ValidationException;

class CookieScanController extends Controller
{
    private const RECORD_KEYS = [
        'origin',
        'domain',
        'name',
        'path',
        'hostOnly',
        'secure',
        'httpOnly',
        'sameSite',
        'session',
        'expirationDate',
        'category',
        'source',
    ];

    public function store(Request $request): JsonResponse
    {
        if (array_diff(array_keys($request->all()), ['scanId', 'records'])) {
            throw ValidationException::withMessages([
                'payload' => 'Only scanId and metadata records are accepted.',
            ]);
        }

        $recordKeys = implode(',', self::RECORD_KEYS);
        $data = $request->validate([
            'scanId' => ['required', 'uuid'],
            'records' => ['present', 'array', 'max:5000'],
            'records.*' => ['required', 'array:'.$recordKeys],
            'records.*.origin' => ['required', 'url:http,https', 'max:2048'],
            'records.*.domain' => ['required', 'string', 'max:255'],
            'records.*.name' => ['required', 'string', 'max:255'],
            'records.*.path' => ['required', 'string', 'max:2048'],
            'records.*.hostOnly' => ['required', 'boolean'],
            'records.*.secure' => ['required', 'boolean'],
            'records.*.httpOnly' => ['required', 'boolean'],
            'records.*.sameSite' => ['required', 'in:unspecified,no_restriction,lax,strict'],
            'records.*.session' => ['required', 'boolean'],
            'records.*.expirationDate' => ['nullable', 'numeric', 'min:0', 'max:99999999999'],
            'records.*.category' => ['required', 'string', 'max:80'],
            'records.*.source' => ['required', 'in:open_tab,closed_tab_cookies'],
        ]);

        $scanId = $data['scanId'];
        if (CookieScan::query()->whereKey($scanId)->exists()) {
            return response()->json(['message' => 'This scan was already received.'], 409);
        }

        $siteCount = collect($data['records'])->pluck('origin')->unique()->count();
        $now = now();

        DB::transaction(function () use ($scanId, $data, $siteCount, $now) {
            CookieScan::query()->create([
                'id' => $scanId,
                'site_count' => $siteCount,
                'record_count' => count($data['records']),
            ]);

            if ($data['records'] === []) {
                return;
            }

            CookieRecord::query()->insert(array_map(
                static fn (array $record): array => [
                    'scan_id' => $scanId,
                    'origin' => $record['origin'],
                    'domain' => $record['domain'],
                    'name' => $record['name'],
                    'path' => $record['path'],
                    'host_only' => $record['hostOnly'],
                    'secure' => $record['secure'],
                    'http_only' => $record['httpOnly'],
                    'same_site' => $record['sameSite'],
                    'is_session' => $record['session'],
                    'expiration_date' => $record['expirationDate'],
                    'category' => $record['category'],
                    'source' => $record['source'],
                    'created_at' => $now,
                    'updated_at' => $now,
                ],
                $data['records']
            ));
        });

        return response()->json([
            'scanId' => $scanId,
            'recordCount' => count($data['records']),
            'siteCount' => $siteCount,
        ], 201);
    }
}
