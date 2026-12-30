# ServerPulse API (Companion Agent)

Lightweight, zero-dependency Python 3 monitoring & control API designed for the **ServerPulse** Android app. Runs on any Linux server using only the Python 3 standard library.

## Quick Install
```bash
sudo bash install.sh
```
This installs `server.py` to `/opt/serverpulse-api/`, creates/preserves `/etc/serverpulse-api/config.json` (`0600`) with a random bearer token, enables `serverpulse-api.service`, and prints the pairing URI (`serverpulse://add?...`).

To print the pairing URI and an ASCII QR code (if `qrencode` is installed) later:
```bash
python3 /opt/serverpulse-api/server.py --show-qr
```

To uninstall:
```bash
sudo bash uninstall.sh
```

## Docker Deployment
See [Dockerfile](Dockerfile) and [docker-compose.yml](docker-compose.yml). Copy [config.example.json](config.example.json) to `config.json`, set a strong token, and run `docker compose up -d`.

## Endpoints
All `/api/*` endpoints require `Authorization: Bearer <token>`.
- `GET  /health` — unauthenticated health check (`{"ok": true}`)
- `GET  /api/status` — CPU, RAM, load, uptime, thermals, optional GPU, filesystems, standby-safe drives, `capabilities`
- `GET  /api/history` — in-memory ring buffer of CPU %, RAM %, peak temp
- `GET  /api/apps` — installed/running **user** apps & services (`show_system: false` by default)
- `POST /api/apps/<type>/<name>/<action>` — `start`/`stop`/`restart` (non-system services/snaps), optional `uninstall` (disabled unless `"allow_app_uninstall": true`)
- `GET  /api/docker` — list containers (when `docker.enabled` is true)
- `GET  /api/docker/<name>/logs?lines=100` — container logs (max 300 lines)
- `POST /api/docker/<name>/<action>` — `start`, `stop`, or `restart`
- `GET  /api/remote` — optional SSH-monitored remote NAS target(s) (`remote_targets` or legacy `remote_nas`)
- `POST /api/remote/standby` / `POST /api/remote/<id>/standby` — spin down remote HDD
- `GET  /api/backup` / `POST /api/backup/run` — optional systemd backup service/timer + log tail
- `GET  /api/links` — configured HTTP/HTTPS quick links (`services`)
- `GET  /api/system/logs?unit=<allowlisted>&lines=80` — allowlisted `journalctl` viewer
- `POST /api/nas/standby` — spin down local configured drives (`hdparm -y`)
- `POST /api/nas/power?action=reboot|shutdown` — disabled unless `"allow_power_actions": true`

## Testing
```bash
python3 -m unittest discover -s tests -v
```

## Security Model
- Constant-time Bearer token validation (`hmac.compare_digest`).
- Zero arbitrary shell execution — all subprocess calls use explicit argument lists.
- Strict regex validation on names, hard denylist on critical OS services/packages, and opt-in flags for destructive actions (`allow_app_uninstall`, `allow_power_actions`).
- Standby-safe HDD checks (`hdparm -C` only; cached `df` while remote drives sleep).
