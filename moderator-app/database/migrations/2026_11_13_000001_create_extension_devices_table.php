<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::create('extension_devices', function (Blueprint $table) {
            $table->uuid('id')->primary();
            $table->string('label', 80)->default('SessionVault device');
            $table->string('extension_version', 32);
            $table->timestamp('last_seen_at')->index();
            $table->timestamps();
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('extension_devices');
    }
};
