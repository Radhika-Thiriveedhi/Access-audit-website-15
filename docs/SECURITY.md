# Security Posture

- HTTP headers include `X-Content-Type-Options: nosniff`, `X-Frame-Options: SAMEORIGIN`, `Cross-Origin-Opener-Policy: same-origin`, and strict CSP.
- Session CSRF tokens guard POST actions when `WTF_CSRF_ENABLED` is active.
