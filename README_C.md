# Module C: adversarial test suite and evaluation

Module C attacks the team's own authentication service and measures the three login
methods (password, password + TOTP, passkey). Only the team's own service is tested.

## What has been done

- Statistics code (median, percentile, bootstrap interval) with tests.
- Readers for the friction log and the server timing log, with a format test.
- A recorder that saves attack results, and a script that builds a results table from them.
- Attack tests: replay, brute force and credential stuffing, origin mismatch, account
  enumeration, session fixation and token reuse.
- A software passkey authenticator for the passkey attacks.
- A browser harness that counts the login steps of the three methods.
- A friction campaign: 20 measured logins per method (steps, key presses, time).

## Folders

| Folder | Content |
| --- | --- |
| `attacks/` | Attack tests |
| `tests_e2e/` | Browser tests of the login flows (shared folder) |
| `harness/` | Statistics, log readers, result recorder, results table script, software passkey |
| `tests_c/` | Tests of the Module C tools |

## How to run

```
pytest attacks tests_c
python -m harness.report
python -m harness.friction_campaign
```
