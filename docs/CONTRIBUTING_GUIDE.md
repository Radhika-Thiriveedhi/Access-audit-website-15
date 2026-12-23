# Engineering Contribution Guide

- Keep helper logic modular across `analyzer/` and `routes/`.
- Reuse shared Jinja macros in `templates/_macros.html`.
- Back every feature with pytest unit and API integration tests.

## Pre-PR Verification

Run `python -m pytest -q && python scripts/check_quality.py` before opening pull requests.

See [Control Analytics Guide](CONTROL_ANALYTICS.md) for IAM distribution rules.
