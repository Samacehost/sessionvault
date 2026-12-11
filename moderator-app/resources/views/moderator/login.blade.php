<!doctype html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Moderator Login · SessionVault</title>
    <style>
        :root { color-scheme: dark; font-family: system-ui, sans-serif; background: #0b0c0e; color: #eceff4; }
        * { box-sizing: border-box; }
        body { min-height: 100vh; display: grid; place-items: center; margin: 0; padding: 20px; }
        main { width: min(100%, 400px); padding: 28px; border: 1px solid #323846; border-radius: 12px; background: #111317; }
        h1 { margin: 0 0 8px; font-size: 22px; }
        p { color: #9aa3b2; line-height: 1.5; }
        label { display: block; margin-top: 16px; color: #c3cad5; font-size: 14px; }
        input { width: 100%; margin-top: 6px; padding: 11px; border: 1px solid #323846; border-radius: 6px; background: #0b0c0e; color: #eceff4; font: inherit; }
        button { width: 100%; margin-top: 20px; padding: 11px; border: 0; border-radius: 6px; background: #5e6ad2; color: white; font: inherit; font-weight: 600; cursor: pointer; }
        .error { color: #f85149; }
    </style>
</head>
<body>
<main>
    <h1>SessionVault Moderator</h1>
    <p>Sign in to view cookie metadata collected by an explicit extension scan. Cookie values are not stored here.</p>
    @if ($errors->any())
        <p class="error" role="alert">{{ $errors->first() }}</p>
    @endif
    <form method="post" action="{{ route('moderator.login.submit') }}">
        @csrf
        <label for="email">Moderator email</label>
        <input id="email" name="email" type="email" value="{{ old('email') }}" autocomplete="username" required autofocus>
        <label for="password">Password</label>
        <input id="password" name="password" type="password" autocomplete="current-password" required>
        <button type="submit">Sign in</button>
    </form>
</main>
</body>
</html>
