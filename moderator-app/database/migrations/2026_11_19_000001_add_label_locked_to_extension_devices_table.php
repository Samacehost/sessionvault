<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::table('extension_devices', function (Blueprint $table) {
            $table->boolean('label_locked')->default(false)->after('label');
        });
    }

    public function down(): void
    {
        Schema::table('extension_devices', function (Blueprint $table) {
            $table->dropColumn('label_locked');
        });
    }
};
