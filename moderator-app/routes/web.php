<?php

use App\Http\Controllers\ModeratorAuthController;
use App\Http\Controllers\ModeratorDashboardController;
use Illuminate\Support\Facades\Route;

Route::redirect('/', '/moderator');
Route::get('/moderator/login', [ModeratorAuthController::class, 'showLogin'])->name('moderator.login');
Route::post('/moderator/login', [ModeratorAuthController::class, 'login'])->name('moderator.login.submit');

Route::middleware('moderator.auth')->group(function () {
    Route::get('/moderator', [ModeratorDashboardController::class, 'index'])->name('moderator.dashboard');
    Route::get('/moderator/generate', [ModeratorDashboardController::class, 'generate'])->name('moderator.generate');
    Route::get('/moderator/devices', [ModeratorDashboardController::class, 'devices'])->name('moderator.devices');
    Route::get('/moderator/operations', [ModeratorDashboardController::class, 'operations'])->name('moderator.operations');
    Route::get('/moderator/console', [ModeratorDashboardController::class, 'console'])->name('moderator.console');
    Route::get('/moderator/extension/download', [ModeratorDashboardController::class, 'downloadExtension'])->name('moderator.extension.download');
    Route::post('/moderator/devices/{device}/rename', [ModeratorDashboardController::class, 'renameDevice'])->name('moderator.devices.rename');
    Route::post('/moderator/devices/{device}/commands', [ModeratorDashboardController::class, 'queueDeviceCommand'])->name('moderator.devices.commands.store');
    Route::get('/moderator/commands/{command}', [ModeratorDashboardController::class, 'showCommandStatus'])->name('moderator.commands.show');
    Route::delete('/moderator/commands', [ModeratorDashboardController::class, 'clearCommands'])->name('moderator.commands.clear');
    Route::delete('/moderator/devices/{device}', [ModeratorDashboardController::class, 'destroyDevice'])->name('moderator.devices.destroy');
    Route::post('/moderator/logout', [ModeratorAuthController::class, 'logout'])->name('moderator.logout');
});
