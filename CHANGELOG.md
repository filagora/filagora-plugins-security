# Changelog

All notable changes to this package are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

## [0.1.14] - 2026-12-13

### Added

- The release list can be sorted by the scanner version of the latest scan.

### Changed

- With `filagora-plugins` 0.6.5, the scan result, AI review, re-scan, quarantine and email actions are on a release's edit page instead of on its row in the list.

## [0.1.13] - 2026-12-10

### Added

- Semgrep rules that follow request data through variables (`php-taint.yml`): SQL, code execution, shell commands, includes, `unserialize`, file paths and printed output. A cast, a hash, `escapeshellarg`, `basename`, `htmlspecialchars`, a "keep only letters and digits" `preg_replace`, `bindVars` and the Zen Cart helpers that escape (`zen_db_input`, `zen_draw_*`, `zen_href_link`, `zen_build_keyword_where_clause`) clean the value for the sinks they suit. The result of a method or static call is not treated as request data, so a database row or an API reply fetched with a request value in the query is not flagged.
- Semgrep rules for PHP that has no everyday use (`php-malware.yml`): code run straight out of a decoder, a request value called as a function (the web-shell shape) and code fetched from another server.
- Semgrep rules for JavaScript (`js-security.yml`), which no analyzer but ClamAV looked at before: a decoder into `eval`, `Function` or a timer, decoded markup written into the page, `eval` of a built string, a script added from another server, an obfuscator's string table, a card, security code or password field value passed to a call that sends it out, and page-address data written into the page.
- Fixtures for every Semgrep rule in `tests/semgrep`, run by Semgrep's own test mode (`tests/Feature/SemgrepRulesTest.php` where the binary is installed, and a CI job), and a check that every rule file has one. A guide, "Write a Semgrep rule", covers the rule files, the fixtures and how to choose a severity.

### Changed

- Severity of the new Semgrep rules: code execution, command injection, `unserialize` and the malware shapes are `high`; SQL, file inclusion, file path and several JavaScript rules are `medium`; printed output and a script from another server are `low`. A finding at `high` keeps a release from being archived until it is accepted, which is too much weight for a result that cannot see a whitelist.
- Known limits: assigning a cleaned value back into `$_POST[...]` does not clean it for later uses, a check made in an `if` is not understood, and a file Semgrep cannot parse is reported only as a coverage finding.

## [0.1.12] - 2026-12-08

### Added

- A release whose file is replaced is scanned again, as a new upload (needs filagora-plugins 0.6.4).

## [0.1.11] - 2026-12-02

### Fixed

- Security emails put the plugin name and the detail lines in as plain text, so a Markdown link or image in a plugin name no longer appears in the mail.

### Changed

- Requires `filagora/filagora-core` 0.2.8 or later (for `MailText`).

## [0.1.10] - 2026-11-30

### Added

- `ScanIncomplete`, dispatched when the scan of a new upload does not finish, and a mail to the support address about it.
- `scanner.hold_unfinished_uploads` (on by default): such a release is quarantined if it is already live.

### Changed

- A scan in which any analyzer failed is recorded as failed, including one whose job died. What the other analyzers found still counts for quarantine and archiving.
- A finding's fingerprint now includes the contents of its file, so a decision about it holds only while the file is unchanged. **Findings accepted before this release need to be accepted again** after their release is next scanned.
- The static checks read a function name however its namespace is written, check up to 5000 files (`max_files`) and say when they stop early, and report a file whose syntax check runs out of time.
- The AI review also reads bundled libraries, minified scripts, files with NUL bytes, templates, server settings files and anything holding PHP, reads the plugin's own code first, and names what it read only in part or not at all.
- Semgrep runs with its own settings for what it reads and reports, has no file size limit, and reports its errors as a finding.

## [0.1.9] - 2026-11-30

### Changed

- An archived release can be quarantined, by a scan or by hand (the dashboard offers it), and returns to the archive when the quarantine is lifted. Requires `filagora/filagora-plugins` 0.6.2 or later.

## [0.1.8] - 2026-11-29

### Changed

- Extraction reads each entry through the plugins package's `ZipEntries` instead of `ZipArchive::extractTo()`, so the size limit applies to the bytes that come out; entries that are not the size the archive declares, use a compression method other than store or deflate, or have a password stop the scan, and nothing is left behind. Requires `filagora/filagora-plugins` 0.6.1 or later.

## [0.1.7] - 2026-11-18

### Changed

- Accepts any `filagora/filagora-plugins` from 0.3 up to, not including, 1.0 (`>=0.3 <1.0`), where it listed each minor (`^0.3 || ^0.4 || ^0.5`). A new minor of that package no longer needs a release of this one before a site can take it. Tested against 0.6; this package's CI installs the newest version in the range, so a later minor that breaks something here shows up the next time CI runs.

## [0.1.6] - 2026-11-18

### Changed

- Accepts `filagora/filagora-plugins` 0.5 as well as 0.3 and 0.4 (`^0.3 || ^0.4 || ^0.5`). 0.5 ships an OpenAPI description of that package's JSON API; nothing here changes.

## [0.1.5] - 2026-11-17

### Changed

- Accepts `filagora/filagora-plugins` 0.4 as well as 0.3 (`^0.3 || ^0.4`). 0.4 adds rate limits and cache headers to that package's JSON API; nothing here changes.

## [0.1.4] - 2026-11-14

### Changed

- The licence names Ian Wilson as the copyright holder. No code changes.

## [0.1.3] - 2026-11-13

### Changed

- The README's What it provides section has the same sub-sections as every other Filagora package (Overview, Tables, Commands, Events, Access, Using it). No code changes.

## [0.1.2] - 2026-11-13

### Changed

- The README follows the layout shared by every Filagora package (What it provides, Requirements, Install, Configuration, Extending, Testing, Local development, Licence), so the docs page built from it reads the same as the others. No code changes.

## [0.1.1] - 2026-11-08

### Added

- `filagora-plugins-security.mail.notification`: a host can name a subclass of `SecurityNotification` to build the mail with its own words and layout. `SecurityNotification` is no longer `final` and carries the `$scan` the mail is about. The dashboard's "email the result again" action uses the host's class too.

### Changed

- Security mail is sent from the plugin support address (`filagora-plugins.mail.support_email`) when it is a valid address, else from the application's own, as the plugin mail already was.

## [0.1.0] - 2026-10-22

First release.

### Added

- The scan tables (`plugin_release_security_scans`, `plugin_release_scan_finding_reviews`), their models, and the
  foreign keys from `plugin_releases` to a scan, declared as a schema extension of the plugins package.
- `Scanner`, which runs the registered analyzers over an unpacked release and records one scan; the static PHP,
  ClamAV and Semgrep analyzers; `Analyzers::register()` and the `ReleaseAnalyzer` contract for more.
- `Quarantine` (automatic, by hand, and an optional clear when a re-scan is clean) and `FindingReviews` (accept a
  finding for a plugin by its fingerprint), both gated by `filagora.plugins.security`.
- A scan queued when a release is submitted, `filagora:plugins:security-scan` (with `--prune`) and
  `filagora:plugins:security-sweep` for the host to schedule.
- The advisory AI review and the `LlmReviewer` contract the host binds.
- An archive guard that keeps a release with an unaccepted serious finding active.
- Events, and default emails that `mail.enabled` switches off.
- Staff screens on the plugin releases screen of the plugins package (needs `filagora-plugins` 0.3): the scan result
  and scanner version as columns with filters, the latest scan and AI review as modals, re-scan, AI review,
  quarantine, clear and email-the-author actions, a bulk re-scan, and the scan history on the edit page with
  accepting findings.

### Differences from the site this was extracted from

- The AI review calls a model through your `LlmReviewer`; the HTTP client and usage accounting stay with the host.
- The backtick operator is reported once per use, not once per backtick.
- A `php -l` that fails to run (a missing binary) is no longer reported as a syntax error in the file.
- Scans are read from any filesystem disk; archives on a remote disk are copied to a temporary file first.
- The backfill marker kept in a settings table is gone: `filagora:plugins:security-sweep` covers a version bump.
- Notes, audits: a quarantine leaves a staff note on the plugin; there is no audit-log entry.
- The "hold an auto-published release until its first scan" setting was only ever configuration on the site and is
  not carried over.
