---
title: Write a Semgrep rule
weight: 40
description: Add a rule to the Semgrep analyzer's ruleset, test it with fixtures, and choose a severity that fits what a finding does to a release.
doc_type: how-to
---

You end up with a Semgrep rule that runs on every scan, with a fixture that proves what it reports and what it leaves alone.

## Before you start

- [Release scanning set up](/docs/packages/plugins-security/set-up-release-scanning/) with the `semgrep` analyzer on.
- `semgrep` on the machine where you write rules, to run its test mode.

## Steps

1. Put the rule in a YAML file in `resources/semgrep`, or in the folder you point `ruleset_path` at. The analyzer loads every `.yml` and `.yaml` file in the folder, so a new file needs no wiring. A finding's rule id is `semgrep-` followed by the rule's `id`, so keep ids short and unique.

2. Choose the kind of rule. A plain pattern finds a shape that has no everyday use, such as `eval(base64_decode(...))`. A taint rule (`mode: taint`) follows a value from a source to a sink, and is the right choice when the danger is request data reaching a dangerous call:

   ```yaml
   rules:
     - id: php-taint-unserialize
       languages: [php]
       severity: ERROR
       mode: taint
       message: Request data is unserialized, which allows PHP object injection.
       pattern-sources:
         - pattern: $_GET
         - pattern: $_POST
       pattern-sanitizers:
         - pattern: (int) $X
         - pattern: intval(...)
       pattern-sinks:
         - patterns:
             - pattern: unserialize($D, ...)
             - focus-metavariable: $D
   ```

   List a sanitizer only where it really neutralises that sink. A cast to an integer cleans every sink. `escapeshellarg` cleans only a shell command. A helper from your own framework belongs on the list only after you have read its code.

3. Know three things about how Semgrep behaves:

   - A taint rule treats the result of any function call as tainted when an argument was. List the calls that clean a value as sanitizers, and expect a database row fetched with a request value in the query to look tainted unless you say it is not.
   - A sanitizer that matches the same call as a sink hides that sink. If a call is both a sink and something whose result you want to clean, exclude the sink calls from the sanitizer with `pattern-not`.
   - `metavariable-regex` matches from the start of the text, and a string's text includes its quotes. Begin a regex that looks inside a string with `.*`.

4. Write a fixture with the same name as the rule file, in `tests/semgrep`: `php-taint.yml` is tested by `php-taint.php`, `js-security.yml` by `js-security.js`. Put a comment above each line:

   ```php
   // ruleid: php-taint-unserialize
   unserialize($_COOKIE['state']);

   // ok: php-taint-unserialize
   unserialize($stored_value);
   ```

   Add an `ok:` line for each way the code is safe that you know of (a cast, an escape, a fixed value) and for each way a sanitizer must not hide a real finding.

5. Run Semgrep's test mode over the whole folder:

   ```bash
   semgrep --test --metrics=off --config resources/semgrep tests/semgrep
   ```

   It lists each rule as passed or failed, with the lines it missed and the lines it reported that it should not have. The package's tests run the same command where `semgrep` is installed, and a CI job runs it on every push.

6. Choose the severity from what a finding does to a release, not from how bad the bug would be:

   | Semgrep severity | Finding severity | Use it for |
   | --- | --- | --- |
   | `ERROR` | `high` | A shape that is rare and severe, such as code execution, command injection or code run out of a decoder |
   | `WARNING` | `medium` | A finding a person must read, such as SQL, an include or a file path built from request data |
   | `INFO` | `low` | A candidate that needs context, such as printed output |

   A finding at `high` or above keeps a release from being archived until a moderator accepts it (`archive.keep_at_severity`), and one at `critical` quarantines it. Semgrep findings never reach `critical`. Static analysis cannot see a whitelist or a check made elsewhere, so give a rule `ERROR` only when it is rarely wrong.

7. Try the rules on real code before you rely on them. Run the whole folder over a few plugins and over the code of the application the plugins are for, and read what is reported:

   ```bash
   semgrep scan --config resources/semgrep --metrics=off --no-git-ignore /path/to/code
   ```

   A rule that reports dozens of findings on code you trust needs a sanitizer, a narrower pattern or a lower severity.

8. Raise `FILAGORA_PLUGINS_SECURITY_VERSION` when you deploy changed rules, so the scheduled sweep scans active releases again with them.

## Check it worked

The test command ends with every rule passing. A release that holds a line your rule describes shows a finding with the rule id `semgrep-<your id>`, the file and the line, in the scan's analyzer list.

## Related

- [Set up release scanning](/docs/packages/plugins-security/set-up-release-scanning/)
- [Add an analyzer](/docs/packages/plugins-security/add-an-analyzer/)
- [Quarantine and review findings](/docs/packages/plugins-security/quarantine-and-review-findings/)
- [Plugins security package reference](/docs/packages/plugins-security/)
