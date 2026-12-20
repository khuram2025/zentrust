"""Signed Windows updates for approved Connect evaluation tenants.

Run beside the cloud directory using its Unix account and a separate socket.
Only the station-authenticated GET endpoints below are exposed.
"""
import json
import re
import sys
from pathlib import Path

from aiohttp import web

sys.path.insert(0, str(Path(__file__).resolve().parent))
from cloud import Cloud, now


class WindowsFeed:
    def __init__(self, directory, root):
        self.directory = directory
        self.root = root

    async def fetch(self, request):
        tenant, client, _ = await self.directory.auth(request, station=True)
        file = request.match_info["file"]
        if file not in ("agent.msi", "release.json", "release.sig"):
            raise web.HTTPNotFound()
        channel = request.match_info["channel"]
        root = self.root if channel == "lab" else self.root / "stable"
        try:
            policy = json.loads((root / "policy.json").read_bytes())
        except (FileNotFoundError, ValueError):
            raise web.HTTPNotFound()
        version = policy.get("version", "")
        if (
            policy.get("paused", True)
            or tenant not in policy.get("tenants", [])
            or (channel == "stable" and client["id"] not in policy.get("stations", []))
            or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version)
            or policy.get("until", 0) <= now()
        ):
            raise web.HTTPNotFound()
        path = root / version / file
        if root.is_symlink() or path.parent.is_symlink() or not path.is_file() or path.is_symlink():
            raise web.HTTPNotFound()
        return web.FileResponse(path, headers={"Cache-Control": "private, no-store"})

    def app(self):
        app = web.Application(client_max_size=1024)
        app.router.add_get("/feed/agent/{channel:lab|stable}/{file}", self.fetch, allow_head=False)
        return app


if __name__ == "__main__":
    feed = WindowsFeed(Cloud(), Path("/opt/zt-connect-feed"))
    web.run_app(feed.app(), path="/run/zt-connect-feed/feed.sock", access_log=None)
