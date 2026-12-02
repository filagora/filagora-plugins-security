<?php

declare(strict_types=1);

use Filagora\Plugins\Enums\PluginStatus;
use Filagora\Plugins\Models\PluginRelease;
use Filagora\PluginsSecurity\Analysis\AnalyzerResult;
use Filagora\PluginsSecurity\Analysis\ScanFinding;
use Filagora\PluginsSecurity\Enums\ScanSeverity;
use Filagora\PluginsSecurity\Enums\ScanStatus;
use Filagora\PluginsSecurity\Enums\ScanTrigger;
use Filagora\PluginsSecurity\Jobs\ScanReleaseJob;
use Filagora\PluginsSecurity\Models\SecurityScan;
use Filagora\PluginsSecurity\Notifications\SecurityNotification;
use Filagora\PluginsSecurity\Services\Scanner;
use Filagora\PluginsSecurity\Support\SeriousFindingGuard;
use Filagora\PluginsSecurity\Tests\Support\FakeAnalyzer;
use Illuminate\Notifications\AnonymousNotifiable;
use Illuminate\Support\Facades\Notification;

beforeEach(function () {
    Notification::fake();
    config(['filagora-plugins.mail.support_email' => 'support@example.org']);
});

function partlyFailing(ScanSeverity $severity = ScanSeverity::NONE): void
{
    useAnalyzers(
        new FakeAnalyzer(fn () => AnalyzerResult::failed('no luck'), name: 'bad'),
        new FakeAnalyzer(fn () => AnalyzerResult::completed($severity === ScanSeverity::NONE ? [] : [new ScanFinding('good', 'rule', $severity, 'Found')]), name: 'good'),
    );
}

function scanAs(PluginRelease $release, ScanTrigger $trigger): SecurityScan
{
    return app(Scanner::class)->scan($release, $trigger);
}

function assertStaffToldTheScanIsIncomplete(): void
{
    Notification::assertSentTo(new AnonymousNotifiable, SecurityNotification::class, fn (SecurityNotification $n) => $n->kind === 'scan_incomplete');
}

it('does not call a scan complete when one of its analyzers failed', function () {
    partlyFailing();

    $scan = scanAs(releaseWith(), ScanTrigger::MANUAL);

    expect($scan->status)->toBe(ScanStatus::FAILED)
        ->and($scan->error)->toBe('An analyzer failed: bad.')
        ->and($scan->analyzer_versions['good']['status'])->toBe('completed');
});

it('holds a live release whose upload scan did not finish, and tells staff', function () {
    partlyFailing();
    $release = releaseWith();

    scanAs($release, ScanTrigger::UPLOAD);

    expect($release->refresh()->status)->toBe(PluginStatus::QUARANTINED)
        ->and($release->status_before_quarantine)->toBe(PluginStatus::ACTIVE->value);
    assertStaffToldTheScanIsIncomplete();
});

it('holds a live release whose archive cannot be unpacked', function () {
    useStaticAnalyzerOnly();
    $release = releaseWith(['widget/a' => 'x', 'widget/a/b.php' => '<?php']);

    scanAs($release, ScanTrigger::UPLOAD);

    expect($release->refresh()->status)->toBe(PluginStatus::QUARANTINED);
    assertStaffToldTheScanIsIncomplete();
});

it('holds a live release whose upload scan job died', function () {
    $release = releaseWith();

    (new ScanReleaseJob($release->id, ScanTrigger::UPLOAD))->failed(new RuntimeException('out of memory'));

    expect($release->refresh()->status)->toBe(PluginStatus::QUARANTINED);
    assertStaffToldTheScanIsIncomplete();
});

it('leaves a release alone when the job fails after its scan was recorded', function () {
    useAnalyzers(new FakeAnalyzer(fn () => AnalyzerResult::completed([])));
    $release = releaseWith();
    $job = new ScanReleaseJob($release->id, ScanTrigger::UPLOAD);
    $job->handle(app(Scanner::class));

    $job->failed(new RuntimeException('the mail server is away'));

    expect($release->refresh()->status)->toBe(PluginStatus::ACTIVE)
        ->and(SecurityScan::count())->toBe(1);
});

it('leaves a waiting release in the queue and tells staff', function () {
    partlyFailing();
    $release = releaseWith(status: PluginStatus::MODERATED);

    scanAs($release, ScanTrigger::UPLOAD);

    expect($release->refresh()->status)->toBe(PluginStatus::MODERATED);
    assertStaffToldTheScanIsIncomplete();
});

it('holds nothing when a later scan does not finish', function (ScanTrigger $trigger) {
    partlyFailing();
    $release = releaseWith();

    scanAs($release, $trigger);

    expect($release->refresh()->status)->toBe(PluginStatus::ACTIVE);
    Notification::assertNothingSent();
})->with([ScanTrigger::MANUAL, ScanTrigger::SWEEP, ScanTrigger::RESCAN, ScanTrigger::BACKFILL]);

it('only tells staff when holding is switched off', function () {
    config(['filagora-plugins-security.scanner.hold_unfinished_uploads' => false]);
    partlyFailing();
    $release = releaseWith();

    scanAs($release, ScanTrigger::UPLOAD);

    expect($release->refresh()->status)->toBe(PluginStatus::ACTIVE);
    assertStaffToldTheScanIsIncomplete();
});

it('still quarantines for what the other analyzers found', function () {
    partlyFailing(ScanSeverity::CRITICAL);
    $release = releaseWith();

    scanAs($release, ScanTrigger::MANUAL);

    expect($release->refresh()->status)->toBe(PluginStatus::QUARANTINED);
});

it('never lifts a quarantine on a scan that did not finish', function () {
    config(['filagora-plugins-security.scanner.auto_clear_when_clean' => true]);
    $release = releaseWith();
    useAnalyzers(new FakeAnalyzer(fn () => AnalyzerResult::completed([new ScanFinding('good', 'rule', ScanSeverity::CRITICAL, 'Found')])));
    scanAs($release, ScanTrigger::MANUAL);
    partlyFailing();

    scanAs($release->refresh(), ScanTrigger::MANUAL);

    expect($release->refresh()->status)->toBe(PluginStatus::QUARANTINED);
});

it('keeps a release out of the archive for a finding in a scan that did not finish', function () {
    partlyFailing(ScanSeverity::HIGH);
    $release = releaseWith();
    scanAs($release, ScanTrigger::MANUAL);
    $release->refresh();

    expect(app(SeriousFindingGuard::class)->reasonToKeep($release->plugin, $release))->not->toBeNull();
});

it('puts a plugin name and scan details in the mail as plain text, with no link or image of its own', function () {
    $release = releaseWith();
    $notification = new SecurityNotification(
        'scan_incomplete',
        $release,
        ['plugin' => 'Cool [update now](https://evil.example/login)', 'version' => '1.0'],
        ['Reason: ![](https://evil.example/pixel.gif) [Sign in](https://evil.example/login)'],
        true,
    );

    $html = (string) $notification->toMail(new AnonymousNotifiable)->render();

    expect($html)->not->toContain('<a href="https://evil.example')
        ->and($html)->not->toContain('src="https://evil.example')
        ->and($html)->toContain('update now')
        ->and($html)->toContain('Sign in');
});
