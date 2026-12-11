<?php

use App\Http\Controllers\CookieScanController;
use App\Http\Controllers\ExtensionDeviceController;
use App\Http\Controllers\ModeratorDashboardController;
use Illuminate\Support\Facades\Route;

Route::post('/sessionvault/scans', [CookieScanController::class, 'store'])
    ->middleware(['moderator.api', 'throttle:10,1']);

Route::post('/sessionvault/devices/heartbeat', [ExtensionDeviceController::class, 'heartbeat'])
    ->middleware(['moderator.api', 'throttle:30,1']);

Route::get('/sessionvault/devices/poll', [ExtensionDeviceController::class, 'poll'])
    ->middleware(['moderator.api', 'throttle:120,1']);

Route::post('/sessionvault/devices/commands/{command}/result', [ExtensionDeviceController::class, 'reportCommandResult'])
    ->middleware(['moderator.api', 'throttle:60,1']);

Route::get('/sessionvault/extension/bundle', [ModeratorDashboardController::class, 'downloadBundle'])
    ->middleware(['moderator.api', 'throttle:20,1']);
