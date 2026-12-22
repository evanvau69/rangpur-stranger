# Rangpurs Strangers

A fast, lightweight, real-time anonymous **group chat** website inspired by `twostrangers.bd`.

## Key Features
- **One Shared Group Room**: Everyone chats together in real time via WebSocket.
- **Temporary Non-Permanent Names**: Users receive `Stranger 1`, `Stranger 2`, … on join. IDs are released immediately when leaving and can be switched anytime (`⋮ → New Stranger ID`).
- **Silent Rolling Cleanup (`500 → delete oldest 300`)**: When stored messages reach 500, the oldest 300 are silently removed (leaving the newest 200) and repeated automatically with zero visible notice to chatters.
- **Automatic Slang / Abuse Filter & IP Ban**: Detects English, Banglish, and Bangla abusive words (including obfuscated variants) and immediately disconnects + bans the sender's IP.
- **Admin-Toggleable Smart Assistant Bot**: Friendly Banglish/English/Bangla Q&A bot (transparently labeled with a `BOT` badge). Uses built-in replies by default or an optional Gemini API key configured in `/admin`.
- **Password-Protected Admin Panel (`/admin`)**:
  - Toggle the assistant bot ON/OFF, edit bot name/cooldown/optional Gemini API key
  - View **honest live online count**, message buffer (`X / 500`), and silent trim telemetry
  - Manage banned IPs (view, manually ban, unban) and live-edit the slang filter word list
  - Kick users, inspect reports, or silently clear the room

## Run Locally
```bash
pip install -r requirements.txt
python server.py
```
- Chat app: `http://127.0.0.1:8080`
- Admin panel: `http://127.0.0.1:8080/admin` (default password: `rangpur123` — override with `ADMIN_PASSWORD` env var!)

## Environment Variables (optional)
- `PORT` (default: `8080`)
- `HOST` (default: `0.0.0.0`)
- `ADMIN_PASSWORD` (default: `rangpur123`)
- `TRUST_PROXY` (set `1` behind Nginx/Cloudflare to read `X-Forwarded-For`)
- `GEMINI_API_KEY` (optional, for AI-powered assistant replies)
- `MAX_MESSAGES` (default: `500`)
- `TRIM_DELETE_COUNT` (default: `300`)
