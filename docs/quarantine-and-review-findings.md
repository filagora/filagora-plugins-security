---
title: Quarantine and review findings
weight: 20
description: Quarantine and release plugin releases by hand, and accept a finding you have checked so it stops counting.
doc_type: how-to
---

You end up with moderators who can take a release out of public view, lift that again, and mark a finding as accepted, each with a reason.

## Before you start

- [Release scanning set up](/docs/packages/plugins-security/set-up-release-scanning/).
- Moderators who the access checker allows `filagora.plugins.security`. Remap the key under `gates` in `config/filagora-plugins-security.php` if you use your own.

## Steps

1. Quarantine a release by hand, with a note saying why:

   ```php
   use Filagora\PluginsSecurity\Services\Quarantine;

   $quarantine = app(Quarantine::class);

   $quarantine->quarantine($release, $moderator, 'Phones home to an unknown server');
   ```

   The release's status becomes `quarantined`, the status it had is remembered, and the note is kept.

2. Lift a quarantine after checking. The release goes back to the status it had before:

   ```php
   $quarantine->clear($release, $moderator, 'Checked by hand: it is the update check');
   ```

   A quarantined release stays hidden whatever edits it, and until the quarantine is lifted it can only be rejected.

3. Accept a finding you have checked, so it stops counting for that plugin:

   ```php
   use Filagora\PluginsSecurity\Services\FindingReviews;

   app(FindingReviews::class)->accept($release, $scan, $fingerprint, $moderator, 'Used by the installer');
   ```

   A finding's fingerprint is made from the rule, the file's path and the file's contents. Accepting it stops it counting for as long as that file stays the same, and a changed file is reviewed again. `revoke($release, $fingerprint, $moderator)` takes the acceptance back.

4. Handle a refusal. Each method throws `SecurityRefused` with a reason and a message that is safe to show:

   ```php
   use Filagora\PluginsSecurity\Exceptions\SecurityRefused;

   try {
       $quarantine->quarantine($release, $moderator, $note);
   } catch (SecurityRefused $e) {
       return back()->withErrors(['note' => $e->getMessage()]);
   }
   ```

5. Listen for what happens. `ReleaseQuarantined` fires when a scan or a moderator takes a release out of view (`$moderator` is `null` for a scan), `QuarantineCleared` when one is lifted, `ScanFinished` when a standard scan ends, and `SeriousFindingFlagged` when the scan of a new upload finds something high or worse that nobody has accepted.

## Check it worked

A quarantined release no longer appears in any list, search, download or feed. After `clear()` it does again. An accepted finding no longer counts towards quarantine on the next scan, as long as the file is unchanged.

## Related

- [Set up release scanning](/docs/packages/plugins-security/set-up-release-scanning/)
- [Plugins security package reference](/docs/packages/plugins-security/)
