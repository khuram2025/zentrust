"""Controller side of a pinned, agent-only, outbound ZenTrust gateway."""

import asyncio
import hashlib
import functools
import ssl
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
    cfg = json.loads(
        (
            Path(os.environ.get("CREDENTIALS_DIRECTORY", "/etc/zentrust"))
            / "connector.json"
        ).read_bytes()
    )
    # Stable automatic enrollment is immutable. The optional root-owned
    # transport policy has no authority to change the key, origin or tenant.
    policy=Path("/etc/zentrust/transport.json")
    if cfg.get("cloud") and policy.is_file():
        try:
            options=json.loads(policy.read_bytes())
            if isinstance(options,dict):
                cfg["multiplex"]=options.get("multiplex") is True
                regions=options.get("regions",[])
                if valid_regions(regions,cfg["url"]):
                    cfg["regions"]=regions
        except (OSError,ValueError):
            pass
    if cfg.get("cloud"):
        cfg["discovered"]=discovered(cfg["url"])
    return cfg


def discovered(primary):
    try:
        data=json.loads(Path("/run/zt-directory-public/gateways.json").read_bytes())
        if valid_regions(data,primary) and all(url.startswith("https://gw-") for url in data):
            return data
    except (ValueError,OSError):
        pass
    return []

def valid_regions(regions,primary):
    import re
    return (isinstance(regions,list) and len(regions)<=3 and
            all(isinstance(u,str) and re.fullmatch(
                r"https://[a-z][a-z0-9-]{0,30}[.]zentryc[.]com/zt-cloud/v1",u) for u in regions)
            and len(set(regions+[primary]))==len(regions)+1)


def headers(cfg, path, body=b"", method="GET"):
    stamp = str(int(time.time()))
    nonce = secrets.token_hex(16)
    msg = "\n".join(
        ("ZT1", cfg["id"], stamp, nonce, method, path, hashlib.sha256(body).hexdigest())
    ).encode()
    if cfg.get("regional"):
        msg=b"ZT-REGION-1\n"+cfg["url"].encode()+b"\n"+msg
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
            timeout=(3, 6) if path=="/pulse" else (8, 40),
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


@functools.lru_cache(maxsize=1)
def gateway_tls():
    # One verified trust store per process. Rebuilding the OS CA store
    # for each replacement connection increases RSS during reconnect bursts.
    return ssl.create_default_context(ssl.Purpose.SERVER_AUTH)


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
                ssl=gateway_tls(),
                max_queue=2,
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


async def multiplex(cfg,ready):
    """Optional parallel carriers. Legacy reserve remains available on failure."""
    from websockets.asyncio.client import connect
    # The systemd unit runs python -I. Load only the adjacent packaged file.
    import importlib.util
    spec=importlib.util.spec_from_file_location("h2link",Path(__file__).with_name("h2link.py"))
    module=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    Link=module.Link

    delay=1
    while True:
        await ready.wait()
        try:
            async with connect("wss://"+cfg["url"][8:]+"/multiplex",
                additional_headers=headers(cfg,"/multiplex"),proxy=None,compression=None,
                ssl=gateway_tls(),max_queue=2,max_size=131072,open_timeout=10,close_timeout=2,ping_interval=18,
                ping_timeout=22) as ws:
                link=Link(ws.send,False,pipe_socket)
                try:
                    await link.start()
                    delay=1
                    async for frame in ws:
                        if not isinstance(frame,bytes):
                            break
                        await link.receive(frame)
                finally:
                    await link.stop()
        except Exception:
            pass
        await asyncio.sleep(delay+random.random())
        delay=min(delay*2,30)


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
            # Only explicitly provisioned HTTPS gateways can carry this
            # appliance. The controller credential never comes from discovery.
            import importlib.util
            regions=cfg.get("regions",[])
            if not valid_regions(regions,cfg["url"]):
                raise ValueError("invalid region configuration")
            if regions:
                async with asyncio.TaskGroup() as group:
                    for url in [cfg["url"],*regions]:
                        group.create_task(serve(dict(cfg,url=url,regions=[])))
            elif cfg.get("multiplex") is True and importlib.util.find_spec("h2") is not None:
                async with asyncio.TaskGroup() as group:
                    for _ in range(3):
                        group.create_task(multiplex(cfg, ready))
                    group.create_task(cloud_pool(cfg,ready))
            else:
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
    async def monitor(cfg):
        if not cfg.get("cloud") or cfg["mode"]!="nat" or cfg.get("regions"):
            return await serve(cfg)
        # Reconcile extra pools without dropping primary or unrelated sessions.
        pools={}
        try:
            while True:
                targets={cfg["url"],*discovered(cfg["url"])}
                for url in set(pools)-targets:
                    old=pools.pop(url)
                    old.cancel()
                    await asyncio.gather(old,return_exceptions=True)
                for url in targets:
                    if url in pools and pools[url].done():
                        pools.pop(url).result()
                    if url not in pools:
                        pools[url]=asyncio.create_task(serve(dict(cfg,url=url,regions=[],regional=url!=cfg["url"])))
                await asyncio.sleep(3)
        finally:
            for task in pools.values():
                task.cancel()
            await asyncio.gather(*pools.values(),return_exceptions=True)
    asyncio.run(monitor(config()))
