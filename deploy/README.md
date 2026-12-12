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


## Live demo labs

The landing page section "Watch a real scan" and the full-screen `/stage` view scan two local labs:
the vulnerable shop on `127.0.0.1:8088` and its hardened twin on `127.0.0.1:8089`.

```bash
sudo cp deploy/pentrix-lab@.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now pentrix-lab@vulnerable:8088 pentrix-lab@hardened:8089
```

The public live demo can only ever scan these two configured URLs (`PENTRIX_DEMO_LAB_URL`,
`PENTRIX_DEMO_LAB_FIXED_URL`); the target is never taken from the request. Visitors who press the button
while a demo scan is running join that scan. Turn the feature off with `PENTRIX_LIVE_DEMO=0`; tune the
per-IP cooldown with `PENTRIX_LIVE_DEMO_COOLDOWN` (seconds, default 20). If the labs are not running,
the landing section stays hidden.

If port 8088 is already used by another lab (for example the console's owner-only demo-lab preset), run the
vulnerable twin on another loopback port and point the live demo at it:

```bash
sudo systemctl enable --now pentrix-lab@vulnerable:8090 pentrix-lab@hardened:8089
echo 'PENTRIX_LIVE_DEMO_URL=http://127.0.0.1:8090/' | sudo tee -a /opt/pentrix/.env
```

Caps: `PENTRIX_LIVE_DEMO_MAX_PER_HOUR` (default 20) and `PENTRIX_LIVE_DEMO_MAX_PER_DAY` (default 120) new live scans;
joining a running scan does not count. Live demo scans are tagged `live-demo` and hidden from scan history.

