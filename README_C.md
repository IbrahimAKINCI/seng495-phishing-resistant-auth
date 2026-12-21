# Module C: adversarial test suite and evaluation

Module C attacks the team's own authentication service and measures the three login
methods (password, password + TOTP, passkey). Only the team's own service is tested.

## What has been done

- Statistics code (median, percentile, bootstrap interval) with tests.
- Readers for the friction log and the server timing log, with a format test.
- A recorder that saves attack results, and a script that builds a results table from them.
- Attack tests: replay, brute force and credential stuffing, origin mismatch, real-time
  phishing relay, CSRF, fatigue, account enumeration, session fixation and token reuse.
- A software passkey authenticator for the passkey attacks.
- A browser harness that counts the steps of the three login methods and of TOTP and
  passkey enrolment.
- A friction campaign: 20 measured runs per flow (steps, key presses, time), with box plots.
- Server processing time of a login per method (median, 95th percentile, NFR-4).
- A credential stuffing campaign: 1,000 generated pairs per method and guesses per hour.

## Folders

| Folder | Content |
| --- | --- |
| `attacks/` | Attack tests (and the look-alike site of the phishing test) |
| `tests_e2e/` | Browser tests of the login flows (shared folder) |
| `harness/` | Statistics, log readers, result recorder, results table script, software passkey |
| `tests_c/` | Tests of the Module C tools |

## How to run

```
pytest attacks tests_c
python -m harness.report
python -m harness.friction_campaign
python -m harness.stuffing_campaign
python -m harness.server_time_repeat
python -m harness.compare
```

The campaigns are slow scripts and are not part of CI. Their files go to `results/` and
`docs/`, which are not committed.

## Server time between repeated campaigns

`harness.server_time_repeat` repeats the server time measurement (5 times by default) and
shows how far the medians move between campaigns. Two methods are called different only if
the 95% intervals are separate and the same method is faster in every repeat. Run it with
other programs closed. Every result file, and every box plot (in its `<desc>` and under the
plot), carries the commit, machine and parameters.

## Comparison table (Week 12)

`harness.compare` reads the raw results of the attack suite, the friction campaign and the
server time repeats, and writes one table: attack outcome per method next to steps, key
presses, login time and server time. Attack counts use only the attacks tested on all three
methods. It names the commit of each source and warns when they differ, so run the three
sources on one commit before the table goes into a report.

## How the timing rule is applied (FR-C9)

The requirement: the median response times for existing and unknown accounts differ by less
than 5 ms, with overlapping 95% bootstrap intervals.

- The results table records exactly this rule. A run that does not meet it is shown as a
  finding, with both medians, both intervals and the difference.
- A test fails only if the difference is 5 ms or more, or the intervals do not overlap and
  the difference is at least 1 ms.

The reason: on a fast, quiet machine (CI) the intervals become so narrow that medians less
than 0.3 ms apart do not overlap, so the same code passed in one run and failed in the next.
A difference that small cannot be read over a network. The 1 ms floor is our own choice, not
part of the requirement.
