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
        self.down=set()
        self.status="Active"
        self.listing=[self.region]
        self.calls=[]
        self.clients={}
        self.extra={}
        self.client=SimpleNamespace(discovered=lambda _: self.cache,valid_regions=connector.valid_regions,request=self.request)

    def request(self,cfg,path,body):
        from contextlib import nullcontext
        self.assertEqual(path,"/pulse")
        self.assertEqual(cfg["regional"],cfg["url"]!=self.primary)
        self.calls.append(cfg["url"])
        if cfg["url"] in self.down:
            raise OSError()
        doc=dict(id="demo",status=self.status if cfg["url"]==self.primary else "Active",
                 regions=self.listing,ready=2,clients=self.clients.get(cfg["url"],1),traffic=10,networks=[],
                 expires=int(time.time())+60,started=1,until=int(time.time())+400,plan="Trial")
        doc.update(self.extra.get(cfg["url"],{}))
        return nullcontext(SimpleNamespace(json=lambda:doc))

    def run_pulse(self):
        return self.load().gateways(self.client,{"id":"demo"},{"online":True})

    def load(self):
        # The actual appliance module with a temporary public cache.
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
        return mod

    def test_learn_failover_and_revoke(self):
        _,rows=self.run_pulse()
        self.assertEqual(self.cache,[self.region])
        self.assertEqual(len(rows),2)
        self.assertTrue(all(x["online"] for x in rows))
        self.down={self.primary}
        doc,rows=self.run_pulse()
        self.assertEqual(doc["status"],"Active")
        self.assertEqual([r["online"] for r in rows],[False,True])
        self.down.add(self.region)
        self.assertIsNone(self.run_pulse()[0])
        self.down.clear()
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

    def summary(self):
        mod=self.load()
        ok=SimpleNamespace(returncode=0)
        mod.op.__dict__.update(ETC=self.root,read=lambda p,d="":p.read_text() if p.is_file() else d,
                               require=lambda ok,why:self.assertTrue(ok,why),output=lambda *a:"",
                               run=lambda *a:ok,ok=lambda *a:True,edge=lambda:self.client)
        self.client.version=lambda:"0.0.65-1"
        mod.standalone.__dict__.update(context=dict,publish=lambda state:None,LINK="link")
        mod.configure=lambda:dict(id="demo",public="00")
        mod.address=lambda:"10.0.0.5"
        mod.MODE.write_text("enabled")
        seen=[]
        mod.update("heartbeat",seen.append)
        return seen[-1]

    def test_summary_counts_clients_on_any_gateway_once(self):
        # Both clients moved to the region: the primary's own count is zero.
        self.clients={self.primary:0,self.region:2}
        view=self.summary()
        self.assertEqual([g["clients"] for g in view["gateways"]],[0,2])
        self.assertEqual((view["clients"],view["ready"]),(2,4))
        # While they move, both gateways hold connections of the same two.
        self.clients={self.primary:2,self.region:2}
        self.assertEqual(self.summary()["clients"],2)
        # Losing the primary's answer changes neither.
        self.down={self.primary}
        self.assertEqual(self.summary()["clients"],2)

    def test_tunnels_add_up_only_when_every_gateway_reports_them(self):
        load=lambda busy:dict(busy=busy,available=16-busy,limit=256,capacity_rejections=0)
        self.extra={self.primary:load(3),self.region:load(2)}
        view=self.summary()
        self.assertEqual((view["busy"],view["available"],view["limit"]),(5,27,512))
        self.extra={self.primary:load(3)}
        self.assertEqual(self.summary()["busy"],3)

    def test_address_follows_a_new_lease(self):
        now=self.load().current_address
        port=lambda name,*a,up=True:dict(name=name,up=up,addresses=list(a))
        route=[{"dst":"default","dev":"ens1"}]
        kept=[port("ens1","10.0.0.5/24"),port("ens2","10.1.0.1/24")]
        self.assertEqual(now("10.0.0.5",kept,route),"10.0.0.5")
        moved=[port("ens1","10.0.0.9/24"),port("ens2","10.1.0.1/24")]
        self.assertEqual(now("10.0.0.5",moved,route),"10.0.0.9")
        # nothing known: say what was set up rather than guess
        self.assertEqual(now("10.0.0.5",[],route),"10.0.0.5")
        self.assertEqual(now("10.0.0.5",moved,[]),"10.0.0.5")
        self.assertEqual(now("10.0.0.5",[port("ens1","10.0.0.5/24",up=False)],route),"10.0.0.5")
