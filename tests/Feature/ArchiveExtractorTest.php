<?php

declare(strict_types=1);

use Filagora\PluginsSecurity\Analysis\ArchiveExtractor;
use Filagora\PluginsSecurity\Tests\Support\Zips;

/**
 * @return list<string>
 */
function scanDirectories(): array
{
    return glob(sys_get_temp_dir().'/filagora-scan-*') ?: [];
}

it('unpacks the files and folders of an archive as they are', function () {
    $path = Zips::make(['widget/a.php' => '<?php echo 1;', 'widget/lang/en/b.php' => str_repeat('b', 200_000), 'widget/empty.txt' => ''])->getPathname();
    $zip = new ZipArchive;
    $zip->open($path);
    $zip->addEmptyDir('widget/cache');
    $zip->close();

    $extracted = (new ArchiveExtractor)->extract($path);

    try {
        expect(file_get_contents($extracted['path'].'/widget/a.php'))->toBe('<?php echo 1;')
            ->and(file_get_contents($extracted['path'].'/widget/lang/en/b.php'))->toBe(str_repeat('b', 200_000))
            ->and(file_get_contents($extracted['path'].'/widget/empty.txt'))->toBe('')
            ->and(is_dir($extracted['path'].'/widget/cache'))->toBeTrue();
    } finally {
        $extracted['cleanup']();
    }

    expect(is_dir($extracted['path']))->toBeFalse();
});

it('refuses an archive it cannot unpack within the rules, leaving nothing behind', function (Closure $archive) {
    $path = $archive();
    $before = scanDirectories();

    expect(fn () => (new ArchiveExtractor)->extract($path))->toThrow(RuntimeException::class)
        ->and(scanDirectories())->toBe($before);
})->with([
    'larger than it says' => [fn () => Zips::single(200_000, declare: 10)],
    'smaller than it says' => [fn () => Zips::single(200_000, declare: 300_000)],
    'another compression method' => [fn () => Zips::single(200_000, ZipArchive::CM_BZIP2)],
    'a password' => [fn () => Zips::single(200_000, password: 'secret')],
    'a file and a folder of one name' => [fn () => Zips::make(['widget/x' => '1', 'widget/x/y.php' => '2'])->getPathname()],
    'a name too long to write' => [fn () => Zips::make(['widget/a.php' => '1', 'widget/'.str_repeat('n', 300) => '2'])->getPathname()],
]);

it('counts what comes out against the limit', function () {
    config(['filagora-plugins.archive.max_uncompressed_bytes' => 1000]);
    $before = scanDirectories();

    expect(fn () => (new ArchiveExtractor)->extract(Zips::single(1001)))->toThrow(RuntimeException::class, 'too large')
        ->and(fn () => (new ArchiveExtractor)->extract(Zips::single(200_000, declare: 10)))->toThrow(RuntimeException::class)
        ->and(scanDirectories())->toBe($before);

    $extracted = (new ArchiveExtractor)->extract(Zips::single(1000));
    expect(filesize($extracted['path'].'/widget/data.txt'))->toBe(1000);
    $extracted['cleanup']();
});
