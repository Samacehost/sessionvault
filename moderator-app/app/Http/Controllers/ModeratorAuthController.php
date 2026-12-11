<?php

namespace App\Http\Controllers;

use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\RateLimiter;
use Illuminate\Support\Str;
use Illuminate\Validation\ValidationException;
use Illuminate\View\View;

class ModeratorAuthController extends Controller
{
    public function showLogin(Request $request): View|RedirectResponse
    {
        if ($request->session()->get('moderator_authenticated', false)) {
            return redirect()->route('moderator.dashboard');
        }

        return view('moderator.login');
    }

    public function login(Request $request): RedirectResponse
    {
        $credentials = $request->validate([
            'email' => ['required', 'email', 'max:255'],
            'password' => ['required', 'string', 'max:1024'],
        ]);

        $key = Str::transliterate(Str::lower($request->ip().'|'.$credentials['email']));
        if (RateLimiter::tooManyAttempts($key, 5)) {
            throw ValidationException::withMessages([
                'email' => 'Too many login attempts. Try again in '.RateLimiter::availableIn($key).' seconds.',
            ]);
        }

        $configuredEmail = (string) config('sessionvault.moderator_email');
        $passwordHash = (string) config('sessionvault.moderator_password_hash');
        $emailMatches = $configuredEmail !== '' &&
            hash_equals(Str::lower($configuredEmail), Str::lower($credentials['email']));
        $passwordMatches = $passwordHash !== '' &&
            password_verify($credentials['password'], $passwordHash);

        if (! $emailMatches || ! $passwordMatches) {
            RateLimiter::hit($key, 60);
            throw ValidationException::withMessages([
                'email' => 'The provided moderator credentials are invalid.',
            ]);
        }

        RateLimiter::clear($key);
        $request->session()->regenerate();
        $request->session()->put([
            'moderator_authenticated' => true,
            'moderator_email' => $configuredEmail,
        ]);

        return redirect()->intended(route('moderator.dashboard'));
    }

    public function logout(Request $request): RedirectResponse
    {
        $request->session()->invalidate();
        $request->session()->regenerateToken();

        return redirect()->route('moderator.login');
    }
}
