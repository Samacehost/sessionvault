<?php

namespace App\Console\Commands;

use Illuminate\Console\Command;
use Illuminate\Support\Facades\Artisan;

class ConfigureModerator extends Command
{
    protected $signature = 'sessionvault:configure-moderator';

    protected $description = 'Set the moderator login and generate an extension metadata API token';

    public function handle(): int
    {
        $email = trim((string) $this->ask('Moderator email'));
        if (! filter_var($email, FILTER_VALIDATE_EMAIL)) {
            $this->error('Enter a valid email address.');

            return self::FAILURE;
        }

        $password = (string) $this->secret('Moderator password (minimum 14 characters)');
        if (strlen($password) < 14) {
            $this->error('The moderator password must be at least 14 characters.');

            return self::FAILURE;
        }

        $confirmation = (string) $this->secret('Confirm moderator password');
        if (! hash_equals($password, $confirmation)) {
            $this->error('The passwords did not match.');

            return self::FAILURE;
        }

        $envPath = base_path('.env');
        if (! is_file($envPath)) {
            $this->error('Missing .env file. Copy .env.example to .env first.');

            return self::FAILURE;
        }

        $apiToken = bin2hex(random_bytes(32));
        $contents = file_get_contents($envPath);
        if ($contents === false) {
            $this->error('Could not read the .env file.');

            return self::FAILURE;
        }
        $contents = $this->setEnvValue($contents, 'MODERATOR_EMAIL', $email);
        $contents = $this->setEnvValue(
            $contents,
            'MODERATOR_PASSWORD_HASH',
            password_hash($password, PASSWORD_BCRYPT, ['cost' => 12])
        );
        $contents = $this->setEnvValue($contents, 'MODERATOR_API_TOKEN', $apiToken);

        if (file_put_contents($envPath, $contents, LOCK_EX) === false) {
            $this->error('Could not write moderator settings to .env.');

            return self::FAILURE;
        }
        Artisan::call('config:clear');

        $this->newLine();
        $this->info('Moderator credentials saved. The password was stored as a bcrypt hash.');
        $this->warn('Copy this metadata-only API token into Dashboard > Export, Permissions & Activity now; it will not be shown again:');
        $this->line($apiToken);

        return self::SUCCESS;
    }

    private function setEnvValue(string $contents, string $key, string $value): string
    {
        $pattern = '/^'.preg_quote($key, '/').'=.*/m';
        if (preg_match($pattern, $contents)) {
            return (string) preg_replace_callback(
                $pattern,
                fn (): string => $key.'='.$this->quoteEnvValue($value),
                $contents
            );
        }

        return rtrim($contents).PHP_EOL.$key.'='.$this->quoteEnvValue($value).PHP_EOL;
    }

    private function quoteEnvValue(string $value): string
    {
        return "'".str_replace(['\\', "'"], ['\\\\', "\\'"], $value)."'";
    }
}
