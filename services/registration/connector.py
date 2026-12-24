"""Controller side of a pinned, agent-only, outbound ZenTrust gateway."""

import asyncio
import hashlib
import json
import os
import random
import secrets
import subprocess
import time
from pathlib import Path

import requests
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def config():
    return json.loads(
        (
            Path(os.environ.get("CREDENTIALS_DIRECTORY", "/etc/zentrust"))
            / "connector.json"
        ).read_bytes()
    )


def headers(cfg, path, body=b"", method="GET"):
    stamp = str(int(time.time()))
    nonce = secrets.token_hex(16)
    msg = "\n".join(
        ("ZT1", cfg["id"], stamp, nonce, method, path, hashlib.sha256(body).hexdigest())
    ).encode()
    proof = (
        Ed25519PrivateKey.from_private_bytes(bytes.fromhex(cfg["key"])).sign(msg).hex()
    )
    return {
        "X-ZT-ID": cfg["id"],
        "X-ZT-Time": stamp,
        "X-ZT-Nonce": nonce,
        "X-ZT-Proof": proof,
    }


def request(cfg, path, doc=None, stream=False):
    if not cfg["url"].startswith("https://"):
        raise ValueError("HTTPS required")
    method = "POST" if doc is not None else "GET"
    body = json.dumps(doc, separators=(",", ":")).encode() if doc is not None else b""
    hdr = headers(cfg, path, body, method)
    if doc is not None:
        hdr["Content-Type"] = "application/json"
    with requests.Session() as s:
        s.trust_env = False
        response = s.request(
            method,
            cfg["url"] + path,
            headers=hdr,
            data=body,
            timeout=(8, 40),
            stream=stream,
            allow_redirects=False,
        )
        if response.status_code != 200:
            response.close()
            raise RuntimeError("gateway returned " + str(response.status_code))
        return response


def version():
    return subprocess.check_output(
        ["dpkg-query", "-W", "-f=${Version}", "zentrust-controller"], text=True
    ).strip()


def lease(cfg):
    cfg["epoch"] = request(cfg, "/authority").json()["epoch"]
    return request(
        cfg,
        "/lease",
        {
            "network": cfg["network"],
            "pin_digest": cfg["pin_digest"],
            "mode": cfg["mode"],
            "epoch": cfg["epoch"],
            "seq": time.time_ns(),
            "version": version(),
        },
    ).json()


async def pipe_socket(ws):
    reader, writer = await asyncio.wait_for(
        asyncio.open_connection("127.0.0.1", 8443), 5
    )

    async def to_controller():
        async for data in ws:
            if not isinstance(data, bytes):
                break
            writer.write(data)
            await writer.drain()

    async def to_gateway():
        while chunk := await reader.read(32768):
            await ws.send(chunk)

    jobs = [asyncio.create_task(to_controller()), asyncio.create_task(to_gateway())]
    try:
        await asyncio.wait(jobs, return_when=asyncio.FIRST_COMPLETED)
    finally:
        for task in jobs:
            task.cancel()
        await asyncio.gather(*jobs, return_exceptions=True)
        writer.close()
        await writer.wait_closed()


async def slot(cfg, ready, assigned=None):
    from websockets.asyncio.client import connect

    delay = 1
    while True:
        await ready.wait()
        try:
            async with connect(
                "wss://" + cfg["url"][8:] + "/ready",
                additional_headers=headers(cfg, "/ready"),
                proxy=None,
                max_size=131072,
                compression=None,
                open_timeout=10,
                close_timeout=2,
                ping_interval=18,
                ping_timeout=22,
            ) as ws:
                delay = 1
                if await ws.recv() == "agent" and ready.is_set():
                    if assigned is not None:
                        assigned.set()
                    await pipe_socket(ws)
            if assigned is not None and assigned.is_set():
                return
        except Exception as e:  # noqa: BLE001 - keep other slots live on transport failure
            if assigned is not None and assigned.is_set():
                return
            if delay == 1:
                print("Agent channel reconnect", type(e).__name__, flush=True)
            await asyncio.sleep(delay + random.random())
            delay = min(delay * 2, 25)


# A client may open several TLS streams. Keep spare connections for the next
# burst, retire used ones and avoid leaving a high-water mark of idle sockets.
CLOUD_RESERVE = 16
CLOUD_LIMIT = 256


async def cloud_pool(cfg, ready):
    workers = {}
    try:
        while True:
            for task in list(workers):
                if task.done():
                    workers.pop(task)
                    if not task.cancelled():
                        task.result()
            spare = sum(not assigned.is_set() for assigned in workers.values())
            count = min(CLOUD_LIMIT - len(workers), CLOUD_RESERVE - spare)
            for _ in range(count):
                assigned = asyncio.Event()
                workers[asyncio.create_task(slot(cfg, ready, assigned))] = assigned
            await asyncio.sleep(0.15)
    finally:
        for task in workers:
            task.cancel()
        await asyncio.gather(*workers, return_exceptions=True)


async def serve(cfg):
    ready = asyncio.Event()
    if cfg.get("cloud"):
        # Only Zentryc can accept a slot during a valid signed heartbeat lease.
        ready.set()
        if cfg["mode"] == "nat":
            await cloud_pool(cfg, ready)
        return
    tasks = [
        asyncio.create_task(slot(cfg, ready))
        for _ in range(10 if cfg["mode"] == "nat" else 0)
    ]
    last = 0
    try:
        while True:
            standalone = (
                cfg.get("standalone") is True
                and not Path("/etc/zentrust/ha-address").exists()
            )
            if not standalone and not Path("/run/zt-ha-active").is_file():
                raise RuntimeError("active-role marker missing")
            try:
                _, test = await asyncio.wait_for(
                    asyncio.open_connection("127.0.0.1", 8443), 3
                )
                test.close()
                await test.wait_closed()
                result = await asyncio.to_thread(lease, cfg)
                if result["epoch"] != cfg["epoch"] or result["expires"] <= time.time():
                    raise RuntimeError("invalid lease")
                if not ready.is_set():
                    print("Agent endpoint registered", flush=True)
                if standalone and Path("/run/zt-outbound").is_dir():
                    Path("/run/zt-outbound/lease").write_text(str(int(result["expires"])))
                last = time.monotonic()
                ready.set()
                await asyncio.sleep(55 + random.random() * 5)
            except Exception as e:  # noqa: BLE001 - revoke readiness after missed renewals
                print("Lease renewal unavailable", type(e).__name__, flush=True)
                if time.monotonic() - last > 150:
                    ready.clear()
                await asyncio.sleep(10)
    finally:
        for t in tasks:
            t.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


if __name__ == "__main__":
    asyncio.run(serve(config()))
