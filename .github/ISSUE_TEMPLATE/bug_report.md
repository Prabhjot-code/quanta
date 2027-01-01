---
name: bug report
about: Something validated something it shouldn't have (or vice versa)
title: ""
labels: bug
assignees: ""
---

**Suite that should have caught this**
Which existing test is closest, and why didn't it fail? If the answer is
"no suite covers it", that's the first finding.

**Reproduction**
Minimal commands/code. If it's a validation bug, say what the *right*
rejection reason would be — a rejection for the wrong reason is a false
pass (see CONTRIBUTING.md rule 1).

**Expected vs observed**

**Environment**
Python version / profile (`QUANTA_PROFILE`, `QUANTA_HASH`) if set.

**Security-sensitive?**
If you'd rather not post it publicly, see SECURITY.md.
