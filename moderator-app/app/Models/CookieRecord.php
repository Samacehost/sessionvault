<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;

class CookieRecord extends Model
{
    protected $fillable = [
        'scan_id',
        'origin',
        'domain',
        'name',
        'path',
        'host_only',
        'secure',
        'http_only',
        'same_site',
        'is_session',
        'expiration_date',
        'category',
        'source',
    ];

    protected function casts(): array
    {
        return [
            'host_only' => 'boolean',
            'secure' => 'boolean',
            'http_only' => 'boolean',
            'is_session' => 'boolean',
            'expiration_date' => 'float',
        ];
    }

    public function scan(): BelongsTo
    {
        return $this->belongsTo(CookieScan::class, 'scan_id');
    }
}
