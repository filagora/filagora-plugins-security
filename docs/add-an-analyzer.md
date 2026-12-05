---
title: Add an analyzer
weight: 30
description: Write your own check that runs against every extracted release, and connect a language model for the advisory AI review.
doc_type: how-to
---

You end up with a check of your own that runs on every scan, and optionally an AI review through the language model you choose.

## Before you start

- `filagora/filagora-plugins-security` installed.
- A package or application with a service provider.

## Steps

1. Implement `ReleaseAnalyzer`. It must never run code from the archive, and it must be safe to run again:

   ```php
   use Filagora\PluginsSecurity\Analysis\AnalyzerResult;
   use Filagora\PluginsSecurity\Analysis\ScanContext;
   use Filagora\PluginsSecurity\Analysis\ScanFinding;
   use Filagora\PluginsSecurity\Contracts\ReleaseAnalyzer;
   use Filagora\PluginsSecurity\Enums\ScanSeverity;

   final class BundledInstallerAnalyzer implements ReleaseAnalyzer
   {
       public function name(): string
       {
           return 'bundled_installer';
       }

       public function version(): string
       {
           return '1';
       }

       public function isAvailable(): bool
       {
           return true;
       }

       public function analyze(ScanContext $context): AnalyzerResult
       {
           $findings = [];

           foreach ($context->files() as $file) {
               if ($file->getFilename() === 'install.php') {
                   $findings[] = new ScanFinding(
                       analyzer: $this->name(),
                       ruleId: 'leftover_installer',
                       severity: ScanSeverity::MEDIUM,
                       title: 'An installer file is shipped inside the plugin',
                       file: $context->relativePath($file),
                   );
               }
           }

           return AnalyzerResult::completed($findings);
       }
   }
   ```

   `name()` is the key in a scan's analyzer versions and the `analyzer` of each finding. `version()` is recorded with every scan. When `isAvailable()` is `false`, the analyzer is recorded as skipped and never fails the scan. Return `AnalyzerResult::failed()` if something goes wrong while it runs.

2. Register it in your service provider's `boot` method:

   ```php
   use Filagora\PluginsSecurity\Analysis\Analyzers;

   $this->app->make(Analyzers::class)->register(new BundledInstallerAnalyzer);
   ```

3. Raise `scanner.version` so existing releases are re-scanned with the new check by the sweep.

4. To use the advisory AI review, implement `LlmReviewer`. The package builds the prompts, batches the source and checks what comes back, but it knows no provider:

   ```php
   use Filagora\PluginsSecurity\Contracts\LlmReviewer;

   final class MyReviewer implements LlmReviewer
   {
       public function isConfigured(): bool
       {
           return config('services.llm.key') !== null;
       }

       public function model(): string
       {
           return config('services.llm.model');
       }

       public function complete(array $messages): string
       {
           // send $messages to your provider and return the reply's text; throw on failure
       }
   }
   ```

   ```php
   $this->app->bind(LlmReviewer::class, MyReviewer::class);
   ```

   Then set `analyzers.llm.enabled`. Keep timeouts, retries and usage accounting in your implementation. A review runs only when staff ask for it, because it costs money. It can flag a release for a moderator but never quarantines one.

## Check it worked

Scan a release with a file called `install.php`: the scan lists your finding with its rule id and file. With the review enabled, a staff request for an AI review ends with `LlmReviewFinished`.

## Related

- [Set up release scanning](/docs/packages/plugins-security/set-up-release-scanning/)
- [Quarantine and review findings](/docs/packages/plugins-security/quarantine-and-review-findings/)
- [Plugins security package reference](/docs/packages/plugins-security/)
