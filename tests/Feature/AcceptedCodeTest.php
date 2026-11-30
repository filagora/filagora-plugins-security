<?php

declare(strict_types=1);

use Filagora\Plugins\Enums\PluginStatus;
use Filagora\Plugins\Models\PluginRelease;
use Filagora\PluginsSecurity\Analysis\AnalyzerResult;
use Filagora\PluginsSecurity\Analysis\ScanFinding;
use Filagora\PluginsSecurity\Enums\ScanSeverity;
use Filagora\PluginsSecurity\Enums\ScanTrigger;
use Filagora\PluginsSecurity\Models\SecurityScan;
use Filagora\PluginsSecurity\Services\AcceptedFindings;
use Filagora\PluginsSecurity\Services\FindingReviews;
use Filagora\PluginsSecurity\Services\Scanner;
use Filagora\PluginsSecurity\Tests\Support\FakeAnalyzer;

/**
 * Accepting a finding is a judgement about the code as it was read, so it holds for that file only
 * while the file stays the same.
 */
function scannedWith(string $code, string $path = 'widget/a.php'): array
{
    useStaticAnalyzerOnly();
    $release = releaseWith([$path => $code]);

    return [$release, app(Scanner::class)->scan($release, ScanTrigger::MANUAL)];
}

function acceptAll(PluginRelease $release, SecurityScan $scan): void
{
    foreach ($scan->findings as $finding) {
        app(FindingReviews::class)->accept($release, $scan, $finding['fingerprint'], securityOfficer(), 'Checked');
    }
}

it('keeps an acceptance for the same file in a later release', function () {
    [$first, $scan] = scannedWith("<?php\neval(\$installer);\n");
    acceptAll($first, $scan);

    [$second, $later] = scannedWith("<?php\neval(\$installer);\n");

    expect($later->findings[0]['fingerprint'])->toBe($scan->findings[0]['fingerprint'])
        ->and(app(AcceptedFindings::class)->effectiveSeverity($second, $later))->toBe(ScanSeverity::NONE);
});

it('counts a finding again once the file has changed', function (string $changed) {
    [$first, $scan] = scannedWith("<?php\neval(\$installer);\n");
    acceptAll($first, $scan);

    [$second, $later] = scannedWith($changed);

    expect(app(AcceptedFindings::class)->effectiveSeverity($second, $later))->toBe(ScanSeverity::HIGH);
})->with([
    'other code in the same call' => "<?php\neval(\$_POST['x']);\n",
    'the same call fed differently' => "<?php\n\$installer = \$_POST['x'];\neval(\$installer);\n",
]);

it('binds a finding whose file cannot be read to the whole archive', function () {
    useAnalyzers(new FakeAnalyzer(fn () => AnalyzerResult::completed([
        new ScanFinding('fake', 'rule', ScanSeverity::HIGH, 'Found', 'widget/gone.php'),
    ])));

    $one = app(Scanner::class)->scan(releaseWith(['widget/a.php' => '1']), ScanTrigger::MANUAL);
    $other = app(Scanner::class)->scan(releaseWith(['widget/a.php' => '2'], PluginStatus::ACTIVE), ScanTrigger::MANUAL);

    expect($one->findings[0]['fingerprint'])->not->toBe($other->findings[0]['fingerprint']);
});
