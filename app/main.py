"""OAuth2 proxy for Axis Cloud Connect.

- Web UI to configure OAuth2 parameters (persisted in /data/config.json)
- Handles the authorization-code flow incl. state validation
- Persists tokens in /data/tokens.json and refreshes them automatically
- Exposes an API (X-API-Key protected) for external sites to fetch a valid access token
"""

import asyncio, base64, html, json, os, secrets, threading, time
from pathlib import Path
from typing import Optional
from urllib.parse import urlencode

import httpx
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, RedirectResponse

# --- Persistent storage (volume-mounted at /data in the container) ---------
DATA_DIR = Path(os.environ.get("DATA_DIR", "/data"))
DATA_DIR.mkdir(parents=True, exist_ok=True)
CONFIG_FILE, TOKENS_FILE, APIKEY_FILE = (DATA_DIR / "config.json",
                                         DATA_DIR / "tokens.json",
                                         DATA_DIR / "api_key")
_LOCK = threading.Lock()

DEFAULTS = {
    "OAUTH2_CLIENT_NAME": "",
    "OAUTH2_CLIENT_ID": "",
    "OAUTH2_CLIENT_SECRET": "",
    "OAUTH2_REDIRECT_URIS": "",
    "OAUTH2_SCOPES": "openid offline video_service",
    "OAUTH2_AUTHORIZATION_URL": "https://auth.connect.axis.com/oauth2/auth",
    "OAUTH2_TOKEN_URL": "https://auth.connect.axis.com/oauth2/token",
    "OAUTH2_CLIENT_AUTH_METHOD": "client_secret_basic",
}
CONFIG_FIELDS = list(DEFAULTS)


def _read_json(path: Path):
    try:
        with _LOCK:
            return json.loads(path.read_text())
    except (FileNotFoundError, json.JSONDecodeError):
        return None


def _write_json(path: Path, obj) -> None:
    with _LOCK:
        tmp = path.with_suffix(path.suffix + ".tmp")
        tmp.write_text(json.dumps(obj, indent=2))
        tmp.replace(path)


def load_config() -> dict:
    cfg = dict(DEFAULTS)
    cfg.update(_read_json(CONFIG_FILE) or {})
    return cfg


def save_config(new_values: dict) -> dict:
    cfg = load_config()
    for key in CONFIG_FIELDS:
        if key in new_values:
            cfg[key] = new_values[key]
    _write_json(CONFIG_FILE, cfg)
    return cfg


def get_api_key() -> str:
    if APIKEY_FILE.exists():
        key = APIKEY_FILE.read_text().strip()
        if key:
            return key
    key = "acc_" + secrets.token_urlsafe(24)
    APIKEY_FILE.write_text(key)
    return key


def load_tokens() -> dict:
    return _read_json(TOKENS_FILE) or {}


def save_tokens(tokens: dict) -> None:
    _write_json(TOKENS_FILE, tokens)


# --- OAuth2 logic -------------------------------------------------------
PENDING_STATES: dict = {}           # state -> timestamp
LAST_REDIRECT_URI = {"value": ""}   # absolute redirect_uri used at /connect/start


def _new_state() -> str:
    state = secrets.token_urlsafe(24)
    now = time.time()
    for s, ts in list(PENDING_STATES.items()):
        if now - ts > 600:
            PENDING_STATES.pop(s, None)
    PENDING_STATES[state] = now
    return state


def _basic_auth_header(client_id: str, client_secret: str) -> dict:
    raw = base64.b64encode(f"{client_id}:{client_secret}".encode()).decode()
    return {"Authorization": f"Basic {raw}"}


async def _token_request(data: dict, cfg: dict) -> dict:
    data = dict(data)
    headers = {"Accept": "application/json"}
    method = (cfg.get("OAUTH2_CLIENT_AUTH_METHOD") or "").strip().lower()
    if method == "client_secret_basic":
        headers.update(_basic_auth_header(cfg["OAUTH2_CLIENT_ID"],
                                          cfg.get("OAUTH2_CLIENT_SECRET", "")))
    else:  # client_secret_post (anything unknown falls back to POST body)
        data["client_id"] = cfg["OAUTH2_CLIENT_ID"]
        if cfg.get("OAUTH2_CLIENT_SECRET"):
            data["client_secret"] = cfg["OAUTH2_CLIENT_SECRET"]
    async with httpx.AsyncClient(timeout=30) as client:
        resp = await client.post(cfg["OAUTH2_TOKEN_URL"], data=data, headers=headers)
    if resp.status_code != 200:
        raise HTTPException(status_code=502,
                            detail=f"Token endpoint responded {resp.status_code}: {resp.text}")
    return resp.json()


def _merge_tokens(result: dict, previous: dict) -> dict:
    tokens = {
        "access_token": result["access_token"],
        "token_type": result.get("token_type", "Bearer"),
        "scope": result.get("scope", previous.get("scope", "")),
        "expires_at": time.time() + int(result.get("expires_in", 3600)),
        "refresh_token": result.get("refresh_token") or previous.get("refresh_token"),
        "updated_at": time.time(),
    }
    save_tokens(tokens)
    return tokens


async def refresh_tokens(cfg: dict, current: dict) -> dict:
    refresh_token = current.get("refresh_token")
    if not refresh_token:
        raise HTTPException(status_code=400,
                            detail="No refresh token stored - grant access first.")
    result = await _token_request(
        {"grant_type": "refresh_token", "refresh_token": refresh_token}, cfg)
    return _merge_tokens(result, current)


async def ensure_access_token(cfg: dict) -> dict:
    tokens = load_tokens()
    if not tokens.get("access_token"):
        raise HTTPException(status_code=400,
                            detail="No tokens yet - grant access first.")
    if tokens.get("expires_at", 0) - time.time() > 120:   # valid with margin
        return tokens
    return await refresh_tokens(cfg, tokens)              # refresh transparently


# --- Web UI helpers -----------------------------------------------------
CSS = """
body { font-family: system-ui, sans-serif; margin: 2rem auto; max-width: 760px; color: #222; }
h1 { font-size: 1.4rem; } h2 { font-size: 1.1rem; margin-top: 2rem; }
table { border-collapse: collapse; width: 100%; }
td, th { border-bottom: 1px solid #ddd; padding: .5rem; text-align: left; vertical-align: top; }
td.key { width: 45%; font-family: monospace; }
input[type=text], input[type=password] { width: 100%; box-sizing: border-box; padding: .4rem; }
.button, button { display: inline-block; background: #0b5cad; color: #fff; border: 0;
 padding: .6rem 1.2rem; border-radius: 6px; text-decoration: none; font-size: 1rem; cursor: pointer; }
.ok { color: #1a7f37; font-weight: bold; } .bad { color: #b3261e; font-weight: bold; }
code { background: #f2f2f2; padding: .1rem .3rem; border-radius: 4px; }
nav { margin-bottom: 1.5rem; }
nav a { display: inline-block; background: #0b5cad; color: #fff; padding: .6rem 1.2rem;
border-radius: 6px; text-decoration: none; margin-right: 1rem; }
nav a:hover, .button:hover, button:hover { background: #094a8f; }
"""


def esc(value) -> str:
    return html.escape(str(value if value is not None else ""))


def layout(title: str, body: str) -> str:
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<title>{esc(title)}</title><style>{CSS}</style></head>
<body><nav><a href="/">Dashboard</a><a href="/admin/config">Configuration</a></nav>
{body}</body></html>"""


def check_api_key(x_api_key: Optional[str] = Header(default=None)) -> None:
    if x_api_key != get_api_key():
        raise HTTPException(status_code=401, detail="Invalid or missing X-API-Key header.")


# --- Application ------------------------------------------------------------
app = FastAPI(title="Axis Cloud Connect OAuth2 Proxy")
app.add_middleware(CORSMiddleware, allow_origins=["*"],
                   allow_methods=["*"], allow_headers=["*"])


@app.on_event("startup")
async def _startup() -> None:
    get_api_key()  # ensure an API key exists
    asyncio.create_task(_background_refresh())


async def _background_refresh() -> None:
    """Proactively refresh tokens while the container is running."""
    while True:
        try:
            await asyncio.sleep(60)
            cfg, tokens = load_config(), load_tokens()
            if tokens.get("refresh_token") and tokens.get("expires_at", 0) - time.time() < 300:
                await refresh_tokens(cfg, tokens)
        except asyncio.CancelledError:
            return
        except Exception:
            pass  # retry on next tick / on demand


@app.get("/", response_class=HTMLResponse)
async def dashboard() -> str:
    cfg = load_config()
    tokens = load_tokens()
    if tokens.get("access_token"):
        remaining = max(int(tokens.get("expires_at", 0) - time.time()), 0)
        token_status = f'<span class="ok">Valid</span> (access token expires in ~{remaining}s)'
        has_refresh = "yes" if tokens.get("refresh_token") else "no"
    else:
        token_status = '<span class="bad">None - grant access to start</span>'
        has_refresh = "-"
    rows = "".join(
        f"<tr><td class='key'>{esc(k)}</td><td>"
        f"{'&bull;&bull;&bull;&bull;' if k == 'OAUTH2_CLIENT_SECRET' and v else esc(v)}</td></tr>"
        for k, v in cfg.items())
    return layout("Dashboard", f"""
<h1>Axis Cloud Connect OAuth2 Proxy</h1>
<h2>Authorization</h2>
<p>{'<a class="button" href="/connect/start">Grant access</a>' if cfg.get("OAUTH2_CLIENT_ID")
   else '<p class="bad">Set OAUTH2_CLIENT_ID in the configuration first.</p>'}</p>
<h2>Tokens</h2>
<p>Status: {token_status}<br>Refresh token stored: {esc(has_refresh)}</p>
<h2>Configuration</h2>
<table>{rows}</table>
<p><a class="button" href="/admin/config">Edit configuration</a></p>
<p>External sites fetch access tokens via <code>GET /v1/token</code> with header <code>X-API-Key</code>.</p>
""")


@app.get("/connect/start")
async def connect_start(request: Request):
    cfg = load_config()
    if not cfg.get("OAUTH2_CLIENT_ID"):
        raise HTTPException(status_code=400,
                            detail="OAUTH2_CLIENT_ID is not configured yet.")
    # Use the preconfigured redirect URL (first entry if several are configured;
    # falls back to the request-derived URI only when none is configured)
    preconfigured = [u.strip() for u in cfg["OAUTH2_REDIRECT_URIS"].split(",") if u.strip()]
    redirect_uri = preconfigured[0] if preconfigured else str(request.base_url).rstrip("/") + "/connect/callback"
    LAST_REDIRECT_URI["value"] = redirect_uri
    params = {
        "response_type": "code",
        "client_id": cfg["OAUTH2_CLIENT_ID"],
        "redirect_uri": redirect_uri,
        "scope": cfg["OAUTH2_SCOPES"],
        "state": _new_state(),
    }
    return RedirectResponse(cfg["OAUTH2_AUTHORIZATION_URL"] + "?" + urlencode(params))


@app.get("/connect/callback", response_class=HTMLResponse)
async def connect_callback(code: Optional[str] = None, state: Optional[str] = None,
                           error: Optional[str] = None) -> str:
    if error:
        return layout("Authorization failed",
                      f'<h1 class="bad">Authorization failed</h1><p>{esc(error)}</p>')
    if not code or state not in PENDING_STATES:
        raise HTTPException(status_code=400, detail="Invalid or expired state / missing code.")
    PENDING_STATES.pop(state, None)
    result = await _token_request({"grant_type": "authorization_code", "code": code,
                                   "redirect_uri": LAST_REDIRECT_URI["value"]}, load_config())
    tokens = _merge_tokens(result, {})
    return layout("Authorization successful", f"""
<h1 class="ok">Authorization successful</h1>
<p>Access token obtained. Token type: <code>{esc(tokens["token_type"])}</code>,
scope: <code>{esc(tokens["scope"])}</code>.</p>
<p><a class="button" href="/">Back to dashboard</a></p>
""")


@app.get("/admin/config", response_class=HTMLResponse)
async def admin_config_get() -> str:
    cfg = load_config()
    fields = "".join(
        f"<tr><td class='key'>{esc(k)}</td><td>"
        f"<input type='text' name='{esc(k)}' value='{esc(cfg[k])}' autocomplete='off'></td></tr>"
        for k in CONFIG_FIELDS)
    return layout("Configuration", f"""
<h1>OAuth2 Configuration</h1>
<form method="post" action="/admin/config">
<table>{fields}</table>
<p><button type="submit">Save configuration</button></p>
</form>
<h2>API key (for external websites)</h2>
<p><code>{esc(get_api_key())}</code></p>
""")


@app.post("/admin/config")
async def admin_config_post(request: Request) -> RedirectResponse:
    form = await request.form()
    save_config({k: (form.get(k) or "").strip() if k != "OAUTH2_CLIENT_SECRET"
                 else (form.get(k) or "") for k in CONFIG_FIELDS})
    return RedirectResponse("/", status_code=303)


@app.get("/v1/token")
async def v1_token(x_api_key: Optional[str] = Header(default=None)):
    """External websites: returns a valid access token (refreshed transparently)."""
    check_api_key(x_api_key)
    tokens = await ensure_access_token(load_config())
    return {"access_token": tokens["access_token"],
            "token_type": tokens.get("token_type", "Bearer"),
            "expires_at": tokens["expires_at"],
            "scope": tokens.get("scope", "")}


@app.post("/v1/token/refresh")
async def v1_token_refresh(x_api_key: Optional[str] = Header(default=None)):
    """Force an immediate refresh-token rotation."""
    check_api_key(x_api_key)
    tokens = await refresh_tokens(load_config(), load_tokens())
    return {"access_token": tokens["access_token"],
            "token_type": tokens.get("token_type", "Bearer"),
            "expires_at": tokens["expires_at"],
            "scope": tokens.get("scope", "")}


@app.get("/healthz")
async def healthz():
    return {"status": "ok",
            "has_config": bool(load_config().get("OAUTH2_CLIENT_ID")),
            "has_token": bool(load_tokens().get("access_token"))}