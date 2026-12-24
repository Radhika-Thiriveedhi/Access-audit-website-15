"""Production WSGI application entrypoint for AccessAudit."""

from app import create_app

application = create_app()
