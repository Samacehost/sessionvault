<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\HasMany;

class ExtensionDevice extends Model
{
    public $incrementing = false;

    protected $keyType = 'string';

    protected $fillable = [
        'id',
        'label',
        'label_locked',
        'extension_version',
        'last_seen_at',
    ];

    protected function casts(): array
    {
        return [
            'label_locked' => 'boolean',
            'last_seen_at' => 'datetime',
        ];
    }

    public function isOnline(): bool
    {
        return $this->last_seen_at !== null
            && $this->last_seen_at->greaterThanOrEqualTo(now()->subMinutes(3));
    }

    public function commands(): HasMany
    {
        return $this->hasMany(DeviceCommand::class, 'device_id');
    }
}
