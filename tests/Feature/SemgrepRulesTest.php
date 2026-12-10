<?php

declare(strict_types=1);

use Symfony\Component\Process\ExecutableFinder;
use Symfony\Component\Process\Process;

/**
 * Semgrep has its own test mode: each rule file in resources/semgrep has a fixture of the same name in
 * tests/semgrep, with `ruleid:` above a line the rule must report and `ok:` above one it must not.
 * Runs only where the binary is installed (set FILAGORA_TEST_SEMGREP to its path to choose one); CI
 * has its own job for it.
 */
it('reports what the rule fixtures say it should, and nothing else', function () {
    $binary = getenv('FILAGORA_TEST_SEMGREP') ?: (new ExecutableFinder)->find('semgrep');

    if (! is_string($binary) || $binary === '' || ! is_executable($binary)) {
        $this->markTestSkipped('semgrep is not installed.');
    }

    $root = dirname(__DIR__, 2);
    $process = new Process([
        $binary, '--test', '--metrics=off', '--disable-version-check',
        '--config', $root.'/resources/semgrep', $root.'/tests/semgrep',
    ], env: ['HOME' => sys_get_temp_dir()]);
    $process->setTimeout(300)->run();

    expect($process->getExitCode())->toBe(0, $process->getOutput().$process->getErrorOutput());
});

it('has a fixture for every rule file', function () {
    $root = dirname(__DIR__, 2);

    foreach (glob($root.'/resources/semgrep/*.yml') ?: [] as $rules) {
        $name = basename($rules, '.yml');
        $fixtures = glob($root.'/tests/semgrep/'.$name.'.*') ?: [];

        expect($fixtures)->not->toBeEmpty("{$name}.yml has no fixture in tests/semgrep");
    }
});
