<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::create('cookie_scans', function (Blueprint $table) {
            $table->uuid('id')->primary();
            $table->unsignedInteger('site_count');
            $table->unsignedInteger('record_count');
            $table->timestamps();
        });

        Schema::create('cookie_records', function (Blueprint $table) {
            $table->id();
            $table->foreignUuid('scan_id')->constrained('cookie_scans')->cascadeOnDelete();
            $table->string('origin', 2048);
            $table->string('domain');
            $table->string('name');
            $table->string('path', 2048)->default('/');
            $table->boolean('host_only');
            $table->boolean('secure');
            $table->boolean('http_only');
            $table->string('same_site', 32);
            $table->boolean('is_session');
            $table->double('expiration_date')->nullable();
            $table->string('category', 80);
            $table->string('source', 32);
            $table->timestamps();
            $table->index(['domain', 'name']);
            $table->index(['origin', 'scan_id']);
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('cookie_records');
        Schema::dropIfExists('cookie_scans');
    }
};
