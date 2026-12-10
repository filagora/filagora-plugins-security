---
title: Set up release scanning
weight: 10
description: Scan every uploaded plugin release, choose the analyzers and what counts as serious, and re-scan in the background when the rules change.
doc_type: how-to
---

You end up with every plugin release scanned when it is uploaded, serious ones taken out of public view, and older scans refreshed gradually whenever you change the rules.

## Before you start

- `filagora/filagora-plugins` and `filagora/filagora-plugins-security` installed, with their migrations run or adopted.
- A queue worker running. A scan is a queued job that can take minutes.
- Optionally `clamdscan` or `clamscan` for virus scanning, and `semgrep` for rule-based scanning.

## Steps

1. Choose the analyzers in `config/filagora-plugins-security.php`. Each can be switched on or off. The built-in ones are:

   | Analyzer | Needs | Looks for |
   | --- | --- | --- |
   | `static_php` | Nothing | PHP syntax errors, dangerous calls found with the tokenizer, obfuscated payloads, PHAR archives, PHP handlers in `.htaccess` and similar |
   | `clamav` | `clamdscan` or `clamscan` | Any signature match, always critical |
   | `semgrep` | `semgrep` | The rules in `resources/semgrep`: PHP request data reaching a dangerous call (followed through variables), PHP and JavaScript that hides or loads code, and a form field value passed to a call that sends it out. Or your own through `ruleset_path` |

   An analyzer that is off, or whose binary is missing, is recorded as skipped and never fails the scan.

2. Decide what is serious enough to quarantine. A finding at or above `scanner.quarantine_threshold`, `critical` by default, takes the release out of public view, and every list, search, download and feed already treats the `quarantined` status as not public. Findings a moderator has accepted for that plugin do not count:

   ```dotenv
   FILAGORA_PLUGINS_SECURITY_QUARANTINE_THRESHOLD=critical
   FILAGORA_PLUGINS_SECURITY_AUTO_CLEAR_WHEN_CLEAN=false
   ```

   Set `auto_clear_when_clean` to `true` to lift a quarantine when a re-scan finds nothing. A scan in which an analyzer failed is recorded as failed. What the others found still counts, and a release that is already live is quarantined while `hold_unfinished_uploads` is on.

   Semgrep findings are graded for review, not for blocking: only the rare, severe shapes (code execution, command injection, `unserialize` on request data, code run out of a decoder) are `high`; SQL, include and file-path findings are `medium` and output findings are `low`. Static analysis cannot see a whitelist or a check made elsewhere, so a moderator reads them. A finding at `high` also keeps a release from being archived until it is accepted.

3. Give the scan jobs a queue of their own if you want one, with `scanner.queue` (`FILAGORA_PLUGINS_SECURITY_QUEUE`). Set `scanner.timeout_seconds` if scans of large archives need longer.

4. Keep scans current. Raise `scanner.version` whenever the analyzers or their rules change. A release whose latest scan used an older version is stale. Schedule the sweep so stale releases are re-scanned a few at a time:

   ```php
   Schedule::command('filagora:plugins:security-sweep')->everyThirtyMinutes();
   ```

5. Scan by hand when you need to, and prune old history:

   ```bash
   php artisan filagora:plugins:security-scan --release=42 --sync
   php artisan filagora:plugins:security-scan --never-scanned --dry-run
   php artisan filagora:plugins:security-scan --prune
   ```

   `--prune` keeps the latest scan, the one behind a quarantine and the newest of each scanner version.

## Check it worked

Upload a release. A scan appears on it with a worst severity, each analyzer's version and its findings. The uploader and the plugin's owner get one email when the scan of the upload ends. A serious finding in a new upload also tells the support address.

## Related

- [Quarantine and review findings](/docs/packages/plugins-security/quarantine-and-review-findings/)
- [Add an analyzer](/docs/packages/plugins-security/add-an-analyzer/)
- [Plugins security package reference](/docs/packages/plugins-security/)
