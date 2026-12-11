<?php

namespace Tests\Feature;

use App\Console\Commands\ConfigureModerator;
use App\Models\ExtensionDevice;
use Dotenv\Dotenv;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\Schema;
use Tests\TestCase;
use ZipArchive;

class ModeratorDashboardTest extends TestCase
{
    use RefreshDatabase;

    public function test_dashboard_requires_moderator_login(): void
    {
        $this->get('/moderator')->assertRedirect('/moderator/login');
    }

    public function test_moderator_can_sign_in_with_environment_credentials(): void
    {
        config([
            'sessionvault.moderator_email' => 'admin@example.test',
            'sessionvault.moderator_password_hash' => password_hash('correct-horse-battery-staple', PASSWORD_BCRYPT),
        ]);

        $this->post('/moderator/login', [
            'email' => 'admin@example.test',
            'password' => 'correct-horse-battery-staple',
        ])->assertRedirect('/moderator');

        $this->get('/moderator')
            ->assertOk()
            ->assertSee('Metadata only: cookie values and browser-storage values');
    }

    public function test_api_stores_metadata_only_and_rejects_cookie_values(): void
    {
        config(['sessionvault.api_token' => str_repeat('a', 64)]);
        $payload = $this->metadataPayload();

        $this->withToken(str_repeat('a', 64))
            ->postJson('/api/sessionvault/scans', $payload)
            ->assertCreated()
            ->assertJsonPath('recordCount', 1)
            ->assertJsonPath('siteCount', 1);

        $this->assertDatabaseHas('cookie_records', [
            'origin' => 'https://example.test',
            'name' => 'session_id',
        ]);
        $this->assertDatabaseHas('cookie_scans', [
            'id' => $payload['scanId'],
            'record_count' => 1,
        ]);
        $this->assertNotContains('value', Schema::getColumnListing('cookie_records'));
        $this->withSession(['moderator_authenticated' => true, 'moderator_email' => 'admin@example.test'])
            ->get('/moderator')
            ->assertOk()
            ->assertSee('.example.test')
            ->assertSee('session_id');

        $payload['scanId'] = '8a5f8ec2-49cc-4971-a299-ef17a3f031e0';
        $payload['records'][0]['value'] = 'must-not-be-persisted';

        $this->withToken(str_repeat('a', 64))
            ->postJson('/api/sessionvault/scans', $payload)
            ->assertUnprocessable();
        $this->assertDatabaseMissing('cookie_records', ['name' => 'must-not-be-persisted']);
    }

    public function test_metadata_api_requires_bearer_token(): void
    {
        config(['sessionvault.api_token' => str_repeat('b', 64)]);

        $this->postJson('/api/sessionvault/scans', $this->metadataPayload())
            ->assertUnauthorized();
    }

    public function test_device_heartbeat_registers_presence_without_host_fingerprinting(): void
    {
        config(['sessionvault.api_token' => str_repeat('c', 64)]);
        $deviceId = 'c0d0e6b6-6b24-46be-b703-67415dcda78a';

        $this->withToken(str_repeat('c', 64))
            ->postJson('/api/sessionvault/devices/heartbeat', [
                'deviceId' => $deviceId,
                'label' => 'Travel laptop',
                'extensionVersion' => '1.0.0',
            ])
            ->assertOk()
            ->assertJsonPath('deviceId', $deviceId);

        $this->assertDatabaseHas('extension_devices', [
            'id' => $deviceId,
            'label' => 'Travel laptop',
            'extension_version' => '1.0.0',
        ]);
        $this->assertNotContains('hostname', Schema::getColumnListing('extension_devices'));
        $this->assertNotContains('cookie_value', Schema::getColumnListing('extension_devices'));
        $this->withSession(['moderator_authenticated' => true, 'moderator_email' => 'admin@example.test'])
            ->get('/moderator')
            ->assertOk()
            ->assertSee('Travel laptop')
            ->assertSee('Online');

        $this->withToken(str_repeat('c', 64))
            ->postJson('/api/sessionvault/devices/heartbeat', [
                'deviceId' => '7d1dc289-13d4-48b4-9a52-af5a4ec13e56',
                'label' => 'Travel laptop',
                'extensionVersion' => '1.0.0',
                'hostname' => 'not-accepted',
            ])
            ->assertUnprocessable();
    }

    public function test_moderator_password_hash_is_written_as_a_literal_env_value(): void
    {
        $hash = password_hash('correct-horse-battery-staple', PASSWORD_BCRYPT);
        $command = new ConfigureModerator;
        $method = new \ReflectionMethod($command, 'setEnvValue');
        $method->setAccessible(true);
        $contents = $method->invoke($command, "MODERATOR_PASSWORD_HASH=\n", 'MODERATOR_PASSWORD_HASH', $hash);

        $this->assertSame($hash, Dotenv::parse($contents)['MODERATOR_PASSWORD_HASH']);
    }

    public function test_moderator_can_download_preconfigured_extension_zip_bat_and_vbs(): void
    {
        config(['sessionvault.api_token' => str_repeat('d', 64)]);

        $this->get('/moderator/extension/download?format=zip')->assertRedirect('/moderator/login');

        $session = ['moderator_authenticated' => true, 'moderator_email' => 'admin@example.test'];

        $this->withSession($session)
            ->get('/moderator/generate')
            ->assertOk()
            ->assertSee('Select File Format');

        $this->withSession($session)
            ->from('/moderator/generate')
            ->get('/moderator/extension/download?label=PC+1')
            ->assertSessionHasErrors('format');

        $response = $this->withSession($session)
            ->get('/moderator/extension/download?format=zip&label=PC+1');

        $response->assertOk();
        $response->assertHeader('content-type', 'application/zip');

        $file = $response->getFile();
        $zip = new ZipArchive;
        $this->assertTrue($zip->open($file->getPathname()) === true);
        $this->assertNotFalse($zip->locateName('manifest.json'));
        $this->assertNotFalse($zip->locateName('background/service-worker.js'));
        $this->assertNotFalse($zip->locateName('run-sessionvault.bat'));
        $this->assertNotFalse($zip->locateName('run-sessionvault.vbs'));
        $configJson = $zip->getFromName('moderator-config.json');
        $this->assertNotFalse($configJson);
        $config = json_decode($configJson, true);
        $this->assertSame(str_repeat('d', 64), $config['moderatorApiToken']);
        $this->assertSame('PC 1', $config['defaultDeviceLabel']);
        $zip->close();

        $batResponse = $this->withSession($session)
            ->get('/moderator/extension/download?format=bat&label=PC+1');
        $batResponse->assertOk();
        $this->assertStringContainsString('--load-extension=', $batResponse->getContent());
        $this->assertStringContainsString('chrome://extensions', $batResponse->getContent());
        $this->assertStringContainsString('/api/sessionvault/extension/bundle?label=PC%201', $batResponse->getContent());

        $vbsResponse = $this->withSession($session)
            ->get('/moderator/extension/download?format=vbs&label=PC+1');
        $vbsResponse->assertOk();
        $this->assertStringContainsString('WScript.Shell', $vbsResponse->getContent());
        $this->assertStringContainsString('--load-extension=', $vbsResponse->getContent());
        $this->assertStringContainsString('chrome://extensions', $vbsResponse->getContent());

        $this->getJson('/api/sessionvault/extension/bundle')->assertUnauthorized();

        $bundleResponse = $this->withToken(str_repeat('d', 64))
            ->get('/api/sessionvault/extension/bundle?label=PC+2');
        $bundleResponse->assertOk();
        $bundleResponse->assertHeader('content-type', 'application/zip');
    }

    public function test_dashboard_tracks_online_and_offline_devices_and_allows_rename_and_remove(): void
    {
        config(['sessionvault.api_token' => str_repeat('e', 64)]);

        foreach (['pc 1', 'pc 2'] as $i => $label) {
            ExtensionDevice::create([
                'id' => '00000000-0000-4000-8000-00000000000'.($i + 1),
                'label' => $label,
                'extension_version' => '1.0.0',
                'last_seen_at' => now()->subMinutes(10),
            ]);
        }

        foreach (['pc 3', 'pc 4', 'pc 5'] as $i => $label) {
            ExtensionDevice::create([
                'id' => '00000000-0000-4000-8000-00000000001'.($i + 1),
                'label' => $label,
                'extension_version' => '1.0.0',
                'last_seen_at' => now(),
            ]);
        }

        $session = ['moderator_authenticated' => true, 'moderator_email' => 'admin@example.test'];

        $this->withSession($session)
            ->get('/moderator/devices')
            ->assertOk()
            ->assertSee('All (5)')
            ->assertSee('Online (3)')
            ->assertSee('Offline (2)');

        $this->withSession($session)
            ->get('/moderator/devices?device_status=online')
            ->assertOk()
            ->assertSee('pc 3')
            ->assertSee('pc 4')
            ->assertSee('pc 5')
            ->assertDontSee('pc 1');

        $this->withSession($session)
            ->get('/moderator/devices?device_status=offline')
            ->assertOk()
            ->assertSee('pc 1')
            ->assertSee('pc 2')
            ->assertDontSee('pc 3');

        $pc3Id = '00000000-0000-4000-8000-000000000011';
        $this->withSession($session)
            ->post("/moderator/devices/{$pc3Id}/rename", ['label' => 'Office PC 3'])
            ->assertRedirect();

        $this->withToken(str_repeat('e', 64))
            ->postJson('/api/sessionvault/devices/heartbeat', [
                'deviceId' => $pc3Id,
                'label' => 'pc 3',
                'extensionVersion' => '1.0.0',
            ])
            ->assertOk()
            ->assertJsonPath('label', 'Office PC 3');

        $this->assertDatabaseHas('extension_devices', [
            'id' => $pc3Id,
            'label' => 'Office PC 3',
            'label_locked' => true,
        ]);

        $this->withSession($session)
            ->delete("/moderator/devices/{$pc3Id}")
            ->assertRedirect();

        $this->assertDatabaseMissing('extension_devices', ['id' => $pc3Id]);
    }

    public function test_moderator_can_queue_remote_device_commands_and_receive_metadata_results(): void
    {
        $token = str_repeat('f', 64);
        config(['sessionvault.api_token' => $token]);

        $deviceId = '11111111-1111-4111-8111-111111111111';
        ExtensionDevice::create([
            'id' => $deviceId,
            'label' => 'PC 1',
            'extension_version' => '1.0.0',
            'last_seen_at' => now(),
        ]);

        $session = ['moderator_authenticated' => true, 'moderator_email' => 'admin@example.test'];

        $this->withSession($session)
            ->get('/moderator/operations')
            ->assertOk()
            ->assertSee('Inspect Site')
            ->assertSee('Save Session')
            ->assertSee('Scan Open & Closed');

        $this->withSession($session)
            ->post("/moderator/devices/{$deviceId}/commands", [
                'command' => 'inspect_site',
                'origin' => 'https://example.test',
            ])
            ->assertRedirect();

        $heartbeat = $this->withToken($token)
            ->postJson('/api/sessionvault/devices/heartbeat', [
                'deviceId' => $deviceId,
                'label' => 'PC 1',
                'extensionVersion' => '1.0.0',
            ])
            ->assertOk();

        $pending = $heartbeat->json('pendingCommands');
        $this->assertCount(1, $pending);
        $commandId = $pending[0]['id'];
        $this->assertSame('inspect_site', $pending[0]['command']);

        $this->withToken($token)
            ->getJson("/api/sessionvault/devices/poll?deviceId={$deviceId}&once=1")
            ->assertOk()
            ->assertJsonPath('pendingCommands.0.id', $commandId);

        $this->withToken($token)
            ->postJson("/api/sessionvault/devices/commands/{$commandId}/result", [
                'deviceId' => $deviceId,
                'status' => 'completed',
                'result' => [
                    'origin' => 'https://example.test',
                    'cookies' => [['name' => 'sid', 'value' => 'secret']],
                ],
            ])
            ->assertUnprocessable();

        $this->withToken($token)
            ->postJson("/api/sessionvault/devices/commands/{$commandId}/result", [
                'deviceId' => $deviceId,
                'status' => 'completed',
                'result' => [
                    'origin' => 'https://example.test',
                    'confidence' => 'high',
                    'confidenceScore' => 92,
                    'overallAssessment' => 'Authenticated',
                    'authCookieCount' => 2,
                    'totalCookies' => 5,
                ],
            ])
            ->assertOk()
            ->assertJsonPath('status', 'completed');

        $this->withSession($session)
            ->get('/moderator/operations')
            ->assertOk()
            ->assertSee('Completed')
            ->assertSee('https://example.test')
            ->assertSee('92%');

        $this->withSession($session)
            ->get('/moderator/console')
            ->assertOk()
            ->assertSee('Remote Device Dashboard')
            ->assertSee('Sync Device Dashboard');

        $this->withSession($session)
            ->delete('/moderator/commands')
            ->assertRedirect('/moderator/operations');

        $this->assertDatabaseCount('device_commands', 0);
    }

    private function metadataPayload(): array
    {
        return [
            'scanId' => '9369cb8b-fd24-4bdb-92e0-8e826021e6d9',
            'records' => [[
                'origin' => 'https://example.test',
                'domain' => '.example.test',
                'name' => 'session_id',
                'path' => '/',
                'hostOnly' => false,
                'secure' => true,
                'httpOnly' => true,
                'sameSite' => 'lax',
                'session' => false,
                'expirationDate' => 1893456000,
                'category' => 'session_auth',
                'source' => 'open_tab',
            ]],
        ];
    }
}
