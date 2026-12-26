# Changelog

## R2
- Fix Windows metadata false positive: compare only portable fields across path/handle
  observations, preserve within-method ctime checks; retain file ID, size, mtime and
  birthtime checks where applicable. Deny reparse points before and after hashing.
- Test distinct Windows ctime semantics, 32 extra files, native directory junction.
- Windows Python 3.12.16 and 3.14.11: 20 pass, 1 skip on each.
- Linux Python 3.12.16: 20 pass, 1 platform-specific skip; 60 pass / 3 skip overall. No change to manifest format.

- 2026-12-26: initial open-source release under the MIT license.
