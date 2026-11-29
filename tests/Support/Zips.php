<?php

declare(strict_types=1);

namespace Filagora\PluginsSecurity\Tests\Support;

use Illuminate\Http\UploadedFile;
use ZipArchive;

final class Zips
{
    /**
     * A real ZIP upload holding the given entries (name => contents).
     *
     * @param  array<string, string>  $entries
     */
    public static function make(array $entries = ['widget/readme.txt' => 'hello'], string $name = 'widget.zip'): UploadedFile
    {
        $path = tempnam(sys_get_temp_dir(), 'plugin-zip-');
        $zip = new ZipArchive;
        $zip->open($path, ZipArchive::CREATE | ZipArchive::OVERWRITE);

        foreach ($entries as $entry => $contents) {
            $zip->addFromString($entry, $contents);
        }

        $zip->close();

        return new UploadedFile($path, $name, 'application/zip', null, true);
    }

    /**
     * The path of a ZIP with one entry, `widget/data.txt`, of `$bytes` bytes. `$declare` rewrites the
     * size the archive says the entry has.
     */
    public static function single(int $bytes, int $method = ZipArchive::CM_DEFLATE, ?int $declare = null, ?string $password = null): string
    {
        $path = self::make(['widget/data.txt' => str_repeat('a', $bytes)])->getPathname();
        $zip = new ZipArchive;
        $zip->open($path);
        $zip->setCompressionName('widget/data.txt', $method);

        if ($password !== null) {
            $zip->setEncryptionName('widget/data.txt', ZipArchive::EM_AES_256, $password);
        }

        $zip->close();

        if ($declare !== null) {
            $archive = (string) file_get_contents($path);
            // The size sits 22 bytes into the entry's own header and 24 into its directory record.
            $archive = substr_replace($archive, pack('V', $declare), strpos($archive, "PK\x03\x04") + 22, 4);
            $archive = substr_replace($archive, pack('V', $declare), strpos($archive, "PK\x01\x02") + 24, 4);
            file_put_contents($path, $archive);
        }

        return $path;
    }
}
