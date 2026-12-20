"""Exercise the release gate with real signed-member requests."""
import json
from aiohttp.test_utils import TestClient, TestServer
from agentfeed import WindowsFeed
import test_cloud
import unittest
from cloud import now


class FeedTest(unittest.IsolatedAsyncioTestCase):
    asyncSetUp = test_cloud.Directory.asyncSetUp
    setup_key = test_cloud.Directory.setup_key
    sign = test_cloud.Directory.sign
    pulse = test_cloud.Directory.pulse
    asyncTearDown = test_cloud.Directory.asyncTearDown

    async def test_approved_and_paused(self):
        await self.pulse()
        tunnel = await self.client.ws_connect("/ready", headers=self.sign("/ready"))
        response = await self.client.post("/join", json={"network":self.net,"version":"0.0.39"})
        client = await response.json()
        root = self.cloud.root
        version = "0.0.40"
        (root / version).mkdir()
        (root / version / "release.json").write_bytes(b"metadata")
        policy = dict(version=version, until=now()+90, paused=False, tenants=[self.id])
        path = "/feed/agent/lab/release.json"
        async with TestClient(TestServer(WindowsFeed(self.cloud,root).app())) as feed:
            def configure(**options):
                (root / "policy.json").write_text(json.dumps(dict(policy, **options)))
            configure()
            self.assertEqual((await feed.get(path)).status,403)
            headers = self.sign(path,client=client)
            self.assertEqual(await (await feed.get(path, headers=headers)).read(),b"metadata")
            self.assertEqual((await feed.get(path,headers=headers)).status,403)
            for change in (dict(paused=True),dict(tenants=[]),dict(until=now()-1),dict(version="../")):
                configure(**change)
                request = await feed.get(path,headers=self.sign(path,client=client))
                self.assertEqual(request.status,404)
            configure()
            self.doc["online"] = False
            await self.pulse()
            self.assertEqual((await feed.get(path,headers=self.sign(path,client=client))).status,403)
        await tunnel.close()
