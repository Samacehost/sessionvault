<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\HasMany;

class CookieScan extends Model
{
    public $incrementing = false;

    protected $keyType = 'string';

    protected $fillable = [
        'id',
        'site_count',
        'record_count',
    ];

    public function records(): HasMany
    {
        return $this->hasMany(CookieRecord::class, 'scan_id');
    }
}
