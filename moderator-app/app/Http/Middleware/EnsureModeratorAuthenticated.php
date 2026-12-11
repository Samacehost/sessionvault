<?php

namespace App\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

class EnsureModeratorAuthenticated
{
    public function handle(Request $request, Closure $next): Response
    {
        if (! $request->session()->get('moderator_authenticated', false)) {
            return redirect()->route('moderator.login');
        }

        return $next($request);
    }
}
