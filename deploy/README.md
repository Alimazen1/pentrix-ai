# Deployment notes (sanitized)

These are templates of the production setup. Replace every `<placeholder>` with real values on the server only.

## systemd (`deploy/pentrix.service`)

1. Copy the project to `/opt/pentrix`, create the venv and install requirements:
   ```bash
   cd /opt/pentrix
   python3 -m venv .venv
   .venv/bin/pip install -r backend/requirements.txt
   ```
2. Create `/opt/pentrix/.env` from `.env.example` (readable only by root and the service user).
3. Install the unit and start it:
   ```bash
   sudo cp deploy/pentrix.service /etc/systemd/system/pentrix.service
   sudo systemctl daemon-reload
   sudo systemctl enable --now pentrix
   ```

The app listens on `127.0.0.1:8000` only; Caddy terminates HTTPS and proxies to it.

## Caddy (`deploy/Caddyfile.example`)

Point your domain's DNS to the server, put the file at `/etc/caddy/Caddyfile`, then `sudo systemctl reload caddy`.
