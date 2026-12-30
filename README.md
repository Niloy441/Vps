# NiloyCloud Panel

A Python (Flask) cloud workspace / hosting control panel combining three references:

| Reference | What was taken |
|---|---|
| [Railway-RDP](https://github.com/ekefddfjoeroe/Railway-RDP) | Runtime structure: Docker desktop (XFCE + VNC/noVNC) + terminal |
| [Onlyfree / ALPM](https://github.com/Niloy441/Onlyfree) | Premium dark/orange UI: login card, sidebar, KPI cards, server cards, mobile bottom nav, admin screens |
| [Niloy441/Vpn](https://github.com/Niloy441/Vpn) | Core Python engine: per-user workspaces, run/stop/restart, logs, activity tracking, Render-friendly process handling |

## Honest scope

This runs **workspaces/processes inside one container**. Free hosts
(Render/Railway) do not provide KVM virtual machines, nested virtualization,
or persistent disks — so this is a **cloud workspace / bot-and-app hosting
panel**, not a real VPS. The UI shows real host metrics, never fake specs.
On free tiers the filesystem is temporary: user files can be lost on
redeploy/restart. Attach a persistent disk/volume (paid) or back up via
the workspace zip download if the data matters.

## Features

- Register / login / logout, hashed passwords, CSRF, suspended accounts
- First registered account becomes admin (or seed via `ADMIN_USERNAME`/`ADMIN_PASSWORD`)
- Dashboard with real host CPU/RAM/disk + workspace KPIs
- Workspaces: create, start, stop, restart, rename, delete, per-user limits
- File manager: browse, upload (with .zip extract), download file/folder zip,
  create file/folder, rename, delete, built-in code editor
- Terminal inside each workspace (cd persists, history with ↑/↓)
- Live console logs with auto-refresh, clear logs
- Environment variables per workspace (masked in UI)
- Install `requirements.txt` into the workspace from the panel
- Desktop tab: real XFCE RDP desktop in the browser (VNC + vendored noVNC),
  WebSocket-proxied through the panel's own port — works on single-port free hosts.
  Opening the Desktop tab auto-starts it
- Admin panel: users, limits, suspend, roles, all workspaces, audit log
- Activity log per user, change password, mobile bottom navigation

## Run locally

```bash
pip install -r requirements.txt
python3 app.py            # http://127.0.0.1:5000
```

Register the first account — it becomes the admin.

## Deploy free

**Render:** New → Web Service → connect repo (or Public Git Repository) →
Build: `pip install -r requirements.txt` →
Start: `gunicorn app:app --bind 0.0.0.0:$PORT --workers 1 --worker-class gthread --threads 16 --timeout 300` →
set `SECRET_KEY` to a long random value. `render.yaml` is included.

**Railway:** New Project → Deploy from GitHub repo → set `SECRET_KEY`.
`railway.json` + `Procfile` are included. Start command:
`gunicorn app:app --bind 0.0.0.0:$PORT --workers 1 --worker-class gthread --threads 16 --timeout 300`

> Keep **1 worker**: running-process tracking lives in memory.

## Environment variables

See `.env.example`. Important ones: `SECRET_KEY` (required in production),
`BRAND_NAME`, `ALLOW_REGISTER`, `ALLOW_TERMINAL`, `DEFAULT_MAX_WORKSPACES`,
`ADMIN_USERNAME`/`ADMIN_PASSWORD` (optional admin seed), `DATA_DIR`.

## Desktop (RDP)

The included `Dockerfile` contains XFCE + TigerVNC. Opening a workspace's
Desktop tab auto-starts the desktop and connects the vendored noVNC client
through a WebSocket bridge on the panel's own domain/port
(`/api/workspaces/<id>/desktop/ws`, login required) — so it works on
Render/Railway free tiers that expose only one port. The desktop home
folder is the workspace folder. No unauthenticated public tunnels are
created. Running with plain `python3 app.py` on a machine without
XFCE/VNC installed shows an honest "tools missing" message instead.

## Admin panel

The admin panel is **not** inside the user panel. It lives only at
**`/niloy`** (e.g. `https://your-domain/niloy`) with its own admin login.
Normal users never see an admin link or page.

## Security notes

- Terminal and start commands run as the panel's OS user inside the
  container. Only give accounts to people you trust, or set
  `ALLOW_TERMINAL=false`. True per-user isolation needs separate
  containers/VMs, which free hosts do not provide.
- Never commit `.env`, `data/`, or real tokens. Env vars for workspaces
  are stored in the panel database — protect the host account.
