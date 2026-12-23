# Troubleshooting FAQ

- **413 Payload Too Large**: Split exports under 16 MB or tune `MAX_CONTENT_LENGTH`.
- **Missing permissions catalog**: `permissions.csv` is optional; default rules still evaluate roles.

## CSRF Validation

Include `csrf_token` in HTML form posts or `X-CSRF-Token` header on API mutations.
