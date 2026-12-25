"""First boot must be usable from a VM console without DHCP or a device pool."""
import io
import json
import os
from pathlib import Path
import runpy
import tempfile
import unittest
from unittest.mock import patch


class FirstBoot(unittest.TestCase):
    def setUp(self):
        if not hasattr(os, "fchmod"):
            self.enterContext(patch("os.fchmod", create=True))
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.env = runpy.run_path(str(Path(__file__).with_name("zt-setup")))["menu"].__globals__
        self.ports = {"ens160": ["192.168.50.10"]}
        self.plan, self.trial = root / "saved", root / "trial"
        self.commands = []
        self.confirm = self.env["confirm_address"]
        self.env.update(PLAN=self.plan, TRIAL=self.trial, confirm_address=lambda: True,
                        hosts=lambda: self.ports, run=lambda *args, **kw: self.commands.append(args))
        self.enterContext(patch("builtins.print"))
        self.enterContext(patch("time.sleep"))
        self.enterContext(patch("os.ttyname", return_value="/dev/tty1", create=True))

    def menu(self, *answers):
        with patch("pathlib.Path.read_text",return_value="mac"),patch("builtins.input",side_effect=answers):
            return self.env["menu"]()

    def test_single_adapter_dhcp(self):
        self.assertEqual(self.menu(""), ("ens160", "192.168.50.10"))
        self.assertFalse(self.commands)

    def test_adapter_choice(self):
        self.ports["ens192"]=["192.168.60.10"]
        self.assertEqual(self.menu("3","missing","3","ens192","1"),("ens192","192.168.60.10"))

    def test_sudo_wrapper_with_no_lease(self):
        self.ports["ens160"]=[]
        def apply(*args, **kw):
            if args[1]=="apply":
                self.assertFalse(self.plan.exists())
                self.assertTrue(self.trial.exists())
                self.ports["ens160"]=["192.168.50.10"]
        self.env["run"]=apply
        with patch("os.ttyname", return_value="/dev/pts/0"),patch("pathlib.Path.samefile",side_effect=[True,True]) as same:
            self.assertEqual(self.menu("", "192.168.50.10", "255.255.255.0", "192.168.50.1", "1.1.1.1","1"), ("ens160","192.168.50.10"))
            self.assertEqual([c.args[0] for c in same.call_args_list],["/usr/bin/sudo","/dev/tty1"])
        conf=json.loads(self.plan.read_text())["network"]["ethernets"]["ens160"]
        self.assertEqual(conf["addresses"],["192.168.50.10/24"])
        self.assertFalse(conf["dhcp4"])
        self.assertFalse(self.trial.exists())

    def test_no_remote_pairing(self):
        for checks in ([True,False],[False],PermissionError()):
            with patch("os.ttyname",return_value="/dev/pts/1"),patch("pathlib.Path.samefile",side_effect=checks):
                self.assertFalse(self.env["local_console"]())
        with patch("os.ttyname",side_effect=OSError()):
            self.assertFalse(self.env["local_console"]())

    def test_retries(self):
        for gateway in ("192.168.50.0","192.168.50.255","192.168.50.10","192.168.51.1"):
            self.assertEqual(self.menu("2","192.168.50.10/24",gateway,"1.1.1.1","1")[1],"192.168.50.10")
        self.assertFalse(self.commands)

    def test_rollback(self):
        self.plan.write_text("previous")
        self.env["confirm_address"]=lambda:False
        self.menu("2","192.168.50.10/24","192.168.50.1","1.1.1.1","1","1")
        self.assertEqual(self.plan.read_text(),"previous")
        self.assertFalse(self.trial.exists())
        self.assertEqual(self.commands.count(("netplan","apply")),2)

    def test_explicit_confirmation(self):
        for s, ready, expected in [("",True,False),("2\n",True,False),("\n",False,False),("\n",True,True)]:
            with patch("sys.stdin",io.StringIO(s)),patch("select.select",return_value=([1] if ready else [],[],[])):
                self.assertEqual(self.confirm(),expected)

    def test_automatic_transport(self):
        self.env["out"]=lambda *_:json.dumps([{"dst":"100.64.8.0/24"},{"dst":"default"}])
        self.assertEqual(self.env["transport"]()[0],"100.65.0.0/16")


class Pairing(unittest.TestCase):
    def setUp(self):
        import secrets
        self.validate=runpy.run_path(str(Path(__file__).with_name("pairing.py")))["validate"]
        self.doc=dict(client="192.168.50.3",password=secrets.token_hex(16),allow="",activation="",ssh=False,mfa=False,deployment="standalone")
    def test_optional_mfa_and_restricted_default(self):
        self.assertEqual(self.validate(self.doc,"192.168.50.0/24"),["192.168.50.3/32"])
    def test_multi_source(self):
        hosts=self.validate(dict(self.doc,mfa=True,allow="10.11.0.1, 172.18.8.0/24"),"192.168.50.0/24")
        self.assertEqual(hosts[1:],["10.11.0.1/32","172.18.8.0/24"])
    def test_invalid(self):
        for field,value in [("client","10.0.0.1"),("allow","0.0.0.0/0"),("allow","ssh and https"),("allow","10.0.0.0/8"),("ssh","yes"),("mfa",1),("activation","no")]:
            with self.assertRaises(ValueError):
                self.validate(dict(self.doc,**{field:value}),"192.168.50.0/24")


if __name__=="__main__":
    unittest.main()
