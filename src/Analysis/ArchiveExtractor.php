<?php

declare(strict_types=1);

namespace Filagora\PluginsSecurity\Analysis;

use Filagora\Plugins\Enums\ReleaseRefusal;
use Filagora\Plugins\Exceptions\ReleaseRefused;
use Filagora\Plugins\Release\ZipEntries;
use RuntimeException;
use Throwable;
use ZipArchive;

/**
 * Extracts a stored archive into a fresh private temporary directory. A stored archive is trusted
 * no more than a new upload, so its paths and entry count are checked again, and each entry is read
 * through `ZipEntries`, which holds what comes out to the size limit.
 */
class ArchiveExtractor
{
    /**
     * @return array{path: string, cleanup: \Closure(): void}
     */
    public function extract(string $archivePath): array
    {
        if (! is_file($archivePath)) {
            throw new RuntimeException('The release archive was not found.');
        }

        $zip = new ZipArchive;

        if ($zip->open($archivePath, ZipArchive::RDONLY) !== true) {
            throw new RuntimeException('The release archive could not be opened.');
        }

        $maxEntries = (int) config('filagora-plugins.archive.max_entries', 5000);
        $maxBytes = (int) config('filagora-plugins.archive.max_uncompressed_bytes', 200 * 1024 * 1024);

        try {
            if ($zip->numFiles > $maxEntries) {
                throw new RuntimeException("The release archive has too many entries ({$zip->numFiles}).");
            }

            for ($i = 0; $i < $zip->numFiles; $i++) {
                $name = (string) $zip->getNameIndex($i);

                if ($name !== '' && $this->escapes($name)) {
                    throw new RuntimeException("The release archive contains an unsafe path: {$name}");
                }
            }

            $directory = $this->makeDirectory();

            try {
                $this->unpack($zip, new ZipEntries($zip, $maxBytes), $directory);
            } catch (ReleaseRefused $refused) {
                $this->remove($directory);

                throw new RuntimeException($refused->reason === ReleaseRefusal::TOO_LARGE
                    ? 'The release archive is too large once unpacked.'
                    : $refused->getMessage(), previous: $refused);
            } catch (Throwable $failure) {
                $this->remove($directory);

                throw $failure;
            }

            return [
                'path' => $directory,
                'cleanup' => fn () => $this->remove($directory),
            ];
        } finally {
            $zip->close();
        }
    }

    /**
     * Write every entry under the directory. The paths have been checked to stay inside it.
     *
     * @throws ReleaseRefused
     */
    private function unpack(ZipArchive $zip, ZipEntries $entries, string $directory): void
    {
        for ($i = 0; $i < $zip->numFiles; $i++) {
            $name = (string) $zip->getNameIndex($i);

            if ($name === '') {
                continue;
            }

            $target = $directory.'/'.$name;

            if (str_ends_with($name, '/')) {
                $this->ensureDirectory($target);
                $entries->read($i);

                continue;
            }

            $this->ensureDirectory(dirname($target));

            // A name the file system will not take raises a warning and returns false.
            $file = @fopen($target, 'wb');

            if ($file === false) {
                throw $this->notExtracted();
            }

            try {
                $entries->read($i, function (string $chunk) use ($file): void {
                    if (@fwrite($file, $chunk) !== strlen($chunk)) {
                        throw $this->notExtracted();
                    }
                });
            } finally {
                fclose($file);
            }
        }
    }

    private function ensureDirectory(string $directory): void
    {
        if (! is_dir($directory) && ! @mkdir($directory, 0700, true) && ! is_dir($directory)) {
            throw $this->notExtracted();
        }
    }

    private function notExtracted(): RuntimeException
    {
        return new RuntimeException('The release archive could not be extracted.');
    }

    private function makeDirectory(): string
    {
        $directory = sys_get_temp_dir().'/filagora-scan-'.bin2hex(random_bytes(8));

        if (! mkdir($directory, 0700, true) && ! is_dir($directory)) {
            throw new RuntimeException('A directory to scan in could not be created.');
        }

        return $directory;
    }

    private function remove(string $directory): void
    {
        if (! is_dir($directory)) {
            return;
        }

        $items = new \RecursiveIteratorIterator(
            new \RecursiveDirectoryIterator($directory, \RecursiveDirectoryIterator::SKIP_DOTS),
            \RecursiveIteratorIterator::CHILD_FIRST,
        );

        foreach ($items as $item) {
            $item->isDir() ? @rmdir($item->getPathname()) : @unlink($item->getPathname());
        }

        @rmdir($directory);
    }

    private function escapes(string $entry): bool
    {
        $normalized = str_replace('\\', '/', $entry);

        if (str_starts_with($normalized, '/') || preg_match('/^[a-zA-Z]:/', $normalized) === 1) {
            return true;
        }

        return in_array('..', explode('/', $normalized), true);
    }
}
