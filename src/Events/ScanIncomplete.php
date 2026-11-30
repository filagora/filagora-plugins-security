<?php

declare(strict_types=1);

namespace Filagora\PluginsSecurity\Events;

use Filagora\Plugins\Models\PluginRelease;
use Filagora\PluginsSecurity\Models\SecurityScan;
use Illuminate\Foundation\Events\Dispatchable;

/**
 * The scan of a new upload did not finish, so the release has not been fully checked and staff
 * should look. A release that was live has been quarantined first, unless that is switched off.
 * Dispatched for uploads only.
 */
final class ScanIncomplete
{
    use Dispatchable;

    public function __construct(
        public readonly PluginRelease $release,
        public readonly SecurityScan $scan,
    ) {}
}
