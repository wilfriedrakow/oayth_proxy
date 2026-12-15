"""Lists Axis Cloud Connect organizations and their devices.

Obtains the access token from the OAuth2 proxy (GET /v1/token with X-API-Key),
then pages through https://api.connect.axis.com/v1/organizations and renders
name + id in a table. The API key is taken from OAUTH_PROXY_API_KEY or read
from the proxy's data volume (API_KEY_FILE, default /proxy-data/api_key).
"""

import html
import os
from pathlib import Path
from typing import Optional

import httpx
from fastapi import FastAPI, HTTPException, Response
from fastapi.responses import HTMLResponse

PROXY_URL = os.environ.get("OAUTH_PROXY_URL", "http://axis-oauth2-proxy:8080").rstrip("/")
AXIS_API_URL = os.environ.get("AXIS_API_URL", "https://api.connect.axis.com").rstrip("/")
API_KEY_ENV = os.environ.get("OAUTH_PROXY_API_KEY", "").strip()
API_KEY_FILE = Path(os.environ.get("API_KEY_FILE", os.path.join(
    os.environ.get("PROXY_DATA_DIR", "/proxy-data"), "api_key")))
PAGE_SIZE = os.environ.get("PAGE_SIZE", "100")
MAX_PAGES = int(os.environ.get("MAX_PAGES", "100"))  # safety cap on pagination
EDGELINK_URL = os.environ.get("EDGELINK_URL", "https://edgelink.connect.axis.com").rstrip("/")
SNAP_RESOLUTION = os.environ.get("SNAP_RESOLUTION", "1280x720")
SNAP_COMPRESSION = os.environ.get("SNAP_COMPRESSION", "25")


def api_key() -> str:
    if API_KEY_ENV:
        return API_KEY_ENV
    try:
        return API_KEY_FILE.read_text().strip()
    except OSError:
        return ""


async def get_access_token() -> str:
    async with httpx.AsyncClient(timeout=30) as client:
        resp = await client.get(f"{PROXY_URL}/v1/token",
                                headers={"X-API-Key": api_key()})
    if resp.status_code != 200:
        raise HTTPException(status_code=502,
                            detail=f"OAuth proxy responded {resp.status_code}: {resp.text}")
    return resp.json()["access_token"]


async def _fetch_paged(access_token: str, url: str) -> list[dict]:
    """GET a collection endpoint, following cursor pagination to the end."""
    items: list[dict] = []
    cursor: Optional[str] = None
    async with httpx.AsyncClient(timeout=30) as client:
        headers = {"Authorization": f"Bearer {access_token}",
                   "Accept": "application/json"}
        for _ in range(MAX_PAGES):
            params = {"pageSize": PAGE_SIZE}
            if cursor:
                params["cursor"] = cursor
            resp = await client.get(url, headers=headers, params=params)
            if resp.status_code != 200:
                raise HTTPException(status_code=502,
                                    detail=f"Axis API responded {resp.status_code}: {resp.text}")
            data = resp.json()
            items.extend(data.get("items", []))
            pagination = data.get("pagination") or {}
            cursor = pagination.get("nextCursor") if pagination.get("hasMore") else None
            if not cursor:
                break
    return items


async def fetch_organizations(access_token: str) -> list[dict]:
    return await _fetch_paged(access_token, f"{AXIS_API_URL}/v1/organizations")


async def fetch_devices(access_token: str, org_id: str) -> list[dict]:
    return await _fetch_paged(access_token,
                               f"{AXIS_API_URL}/v1/organizations/{org_id}/devices")


CSS = """
body { font-family: system-ui, sans-serif; margin: 2rem auto; max-width: 760px; color: #222; }
h1 { font-size: 1.4rem; }
table { border-collapse: collapse; width: 100%; }
td, th { border-bottom: 1px solid #ddd; padding: .5rem; text-align: left; }
.ok { color: #1a7f37; font-weight: bold; } .bad { color: #b3261e; font-weight: bold; }
code { background: #f2f2f2; padding: .1rem .3rem; border-radius: 4px; }
.button { display: inline-block; background: #0b5cad; color: #fff; border: 0; padding: .4rem .9rem;
 border-radius: 6px; font-size: .9rem; cursor: pointer; }
.button:hover { background: #094a8f; } .button:disabled { background: #8aa5c0; cursor: default; }
.snap { width: 160px; height: 90px; object-fit: cover; border-radius: 4px; display: block; }
"""

app = FastAPI(title="Axis Organizations Browser")


JS = """
function esc(s){return String(s==null?"":s).replace(/[&<>"']/g,function(c){return {"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c];});}
async function loadDevices(orgId, btn){
  btn.disabled = true; btn.textContent = "Loading…";
  try {
    const r = await fetch("/api/organizations/" + encodeURIComponent(orgId) + "/devices");
    if (!r.ok) throw new Error("HTTP " + r.status + ": " + await r.text());
    const devices = await r.json();
    const rows = devices.map(function(d){
      return "<tr><td>" + esc(d.name) + "</td><td><code>" + esc(d.id) + "</code></td>" +
             "<td>" + esc(d.serial) + "</td><td>" + esc((d.tags || []).join(", ")) + "</td>" +
             "<td><img class='snap' loading='lazy' src='/snapshot/" + encodeURIComponent(orgId) + "/" + encodeURIComponent(d.serial) + "'></td></tr>";
    }).join("");
    const box = document.getElementById("devices-" + orgId);
    box.innerHTML =
      "<h2>Devices (" + devices.length + ")</h2>" +
      "<table><tr><th>Name</th><th>ID</th><th>Serial</th><th>Tags</th><th>Snapshot</th></tr>" + rows + "</table>";
    box.querySelectorAll("img.snap").forEach(function(img){
      img.addEventListener("error", function(){
        const span = document.createElement("span");
        span.className = "bad"; span.textContent = "no image";
        img.replaceWith(span);
      });
    });
    document.getElementById("devices-row-" + orgId).hidden = false;
    btn.textContent = devices.length + " device(s)";
  } catch (e) {
    btn.textContent = "Error";
    alert(String(e));
  } finally {
    btn.disabled = false;
  }
}
"""


@app.get("/", response_class=HTMLResponse)
async def index() -> str:
    try:
        token = await get_access_token()
        orgs = await fetch_organizations(token)
    except HTTPException as exc:
        return f"<h1 class='bad'>Error {exc.status_code}</h1><p>{html.escape(str(exc.detail))}</p>"
    rows = []
    for o in orgs:
        org_id = str(o.get("id", ""))
        rows.append(
            "<tr>"
            f"<td>{html.escape(str(o.get('name', '')))}</td>"
            f"<td><code>{html.escape(org_id)}</code></td>"
            f"<td>{html.escape(str(o.get('createdAt', '')))}</td>"
            f"<td><button class='button' onclick=\"loadDevices('{org_id}', this)\">Devices…</button></td></tr>"
            f"<tr id='devices-row-{org_id}' hidden><td colspan='4'><div id='devices-{org_id}'>Loading…</div></td></tr>")
    return f"""<!doctype html><html><head><meta charset="utf-8">
<title>Organizations</title><style>{CSS}</style></head><body>
<h1>Axis Cloud Connect organizations ({len(orgs)})</h1>
<table><tr><th>Name</th><th>ID</th><th>Created</th><th>Devices</th></tr>{''.join(rows)}</table>
<script>{JS}</script>
</body></html>"""


@app.get("/api/organizations")
async def api_organizations():
    """JSON variant for other tools/scripts."""
    token = await get_access_token()
    return await fetch_organizations(token)


@app.get("/api/organizations/{org_id}/devices")
async def api_devices(org_id: str):
    token = await get_access_token()
    return await fetch_devices(token, org_id)


@app.get("/snapshot/{org_id}/{serial}")
async def snapshot(org_id: str, serial: str) -> Response:
    """Proxy a camera snapshot so the browser can embed it in the device list.

    The EdgeLink target path uses the device serial, not the device ID.
    """
    token = await get_access_token()
    url = f"{EDGELINK_URL}/v1/organizations/{org_id}/targets/{serial}/axis-cgi/jpg/image.cgi"
    async with httpx.AsyncClient(timeout=30) as client:
        resp = await client.get(url,
                                headers={"Authorization": f"Bearer {token}"},
                                params={"resolution": SNAP_RESOLUTION,
                                        "compression": SNAP_COMPRESSION})
    if resp.status_code != 200:
        raise HTTPException(status_code=502,
                            detail=f"EdgeLink responded {resp.status_code} for {serial}")
    return Response(content=resp.content,
                    media_type=resp.headers.get("content-type", "image/jpeg"))