import json
import tempfile
import unittest
import time
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import connector


class Heartbeat(unittest.TestCase):
    def setUp(self):
        self.primary="https://zentryc.com/zt-cloud/v1"
        self.region="https://gw-us01.zentryc.com/zt-cloud/v1"
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.cache=[]
        self.fail=set()
        self.status="Active"
        self.listing=[self.region]
        self.calls=[]
        self.client=SimpleNamespace(discovered=lambda _: self.cache,valid_regions=connector.valid_regions,request=self.request)

    def request(self,cfg,path,body):
        from contextlib import nullcontext
        self.assertEqual(path,"/pulse")
        self.assertEqual(cfg["regional"],cfg["url"]!=self.primary)
        self.calls.append(cfg["url"])
        if cfg["url"] in self.fail:
            raise OSError()
        doc=dict(id="demo",status=self.status if cfg["url"]==self.primary else "Active",
                 regions=self.listing,ready=2,clients=1,traffic=10,networks=[],
                 expires=int(time.time())+60,started=1,until=int(time.time())+400,plan="Trial")
        return nullcontext(SimpleNamespace(json=lambda:doc))

    def run_pulse(self):
        # Run the actual appliance module with a temporary public cache.
        import importlib.util
        path=Path(__file__).resolve().parents[2]/"appliance/managed/automatic.py"
        spec=importlib.util.spec_from_file_location("automatic",path)
        mod=importlib.util.module_from_spec(spec)
        def save(path,data,mode):
            self.assertEqual(mode,0o644)
            self.cache=json.loads(data)
        with patch.dict(sys.modules,{"operations":SimpleNamespace(STATE=self.root,atomic=save),
                                     "standalone":SimpleNamespace()}):
            spec.loader.exec_module(mod)
        mod.Path=lambda _:self.root
        return mod.gateways(self.client,{"id":"demo"},{"online":True})

    def test_learn_failover_and_revoke(self):
        _,rows=self.run_pulse()
        self.assertEqual(self.cache,[self.region])
        self.assertEqual(len(rows),2)
        self.assertTrue(all(x["online"] for x in rows))
        self.fail={self.primary}
        doc,rows=self.run_pulse()
        self.assertEqual(doc["status"],"Active")
        self.assertEqual([r["online"] for r in rows],[False,True])
        self.fail.add(self.region)
        self.assertIsNone(self.run_pulse()[0])
        self.fail.clear()
        self.status="Revoked"
        doc,rows=self.run_pulse()
        self.assertEqual(doc["status"],"Revoked")
        self.assertFalse(self.cache)
        self.assertEqual(len(rows),1)

    def test_do_not_follow_untrusted_addresses(self):
        for listing in [["http://gw-us01.zentryc.com/zt-cloud/v1"],
                        ["https://gw-us01.zentryc.com.evil.test/zt-cloud/v1"],
                        [self.region,self.region],["https://127.0.0.1/zt-cloud/v1"]]:
            self.calls.clear()
            self.listing=listing
            self.run_pulse()
            self.assertEqual(self.calls,[self.primary])
