# Contributing to nightwatch-soc

Thank you for helping improve **nightwatch-soc**! Contributions should strengthen defensive security accuracy, readability, testability, and safe data handling.

## Before opening a pull request
- Open an issue first for substantial features or architectural changes.
- Small bug fixes, test additions, and documentation improvements are welcome directly via pull request.
- **Never commit** real logs, passwords, API tokens, private IP inventories, or personal data. Use sanitized synthetic fixtures only.

## Verification
Before submitting a PR, make sure checks pass locally:

```bash
pytest -q tests/test_engines_hardening.py tests/test_security_fixes_1224.py
```

Keep PRs focused on one logical change, describe the problem and fix clearly, and add regression tests for behavior changes.

## Responsible use
This project is intended strictly for authorized defensive security analysis, lab environments, and education.
