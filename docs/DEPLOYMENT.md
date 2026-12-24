# Deployment Guide

Serve `wsgi:application` behind a TLS reverse proxy with strong `ACCESSAUDIT_SECRET_KEY` and `WTF_CSRF_ENABLED=True`.

```bash
gunicorn --bind 0.0.0.0:8000 wsgi:application
```
