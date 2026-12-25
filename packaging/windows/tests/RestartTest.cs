using System;
using System.Collections.Generic;
using System.Drawing;
using System.Windows.Forms;
using Microsoft.Win32;

static class BuildInfo { public const string Version="1.0.0"; }

sealed partial class ConnectClient {
    static void SetNetworkView(RegistryKey key,string id,string profiles,string name,string status="Connected"){
        key.SetValue("View",new System.Web.Script.Serialization.JavaScriptSerializer().Serialize(
            new {status=status,network=id,profiles=profiles,name=name,
                time=DateTimeOffset.UtcNow.ToUnixTimeSeconds().ToString()}));
    }
    static void TestNetworkPicker(RegistryKey key){
        const string first="0123456789abcdef",second="fedcba9876543210",both=first+","+second;
        SetNetworkView(key,"","","","Ready to join");
        using(var ui=new ConnectClient()){
            ui.ShowInTaskbar=false;ui.Opacity=0;ui.ShowStatus();
            Application.DoEvents();
            if(!ui.firstId.Visible || ui.overview.Visible || ui.check.Visible || ui.firstJoin.Enabled)
                throw new Exception("Expected a dedicated first-run screen.");
            ui.firstId.Text="bad";
            ui.firstJoin.PerformClick();
            if(Read("NetworkRequest")!="" || !ui.firstNote.Text.Contains("16"))throw new Exception("Invalid ID accepted.");
            ui.firstId.Text=" "+first.ToUpperInvariant()+" ";
            ui.firstJoin.PerformClick();
            if(Read("NetworkRequest")!=first || ui.firstJoin.Enabled || !ui.firstId.Visible)
                throw new Exception("Join must submit a normalized request only once.");
            key.DeleteValue("NetworkRequest");
            SetNetworkView(key,"","","","Discovering network");ui.RefreshState();
            if(!ui.firstId.ReadOnly || ui.overview.Visible)throw new Exception("Premature join.");
            SetNetworkView(key,"","","","Ready to join");ui.RefreshState();
            if(!ui.firstJoin.Enabled || ui.firstId.Text.Trim().ToLowerInvariant()!=first)
                throw new Exception("Retry lost the ID.");
            SetNetworkView(key,first,first,"West office","Awaiting approval");ui.RefreshState();
            if(ui.firstId.Visible || !ui.overview.Visible || ui.state.Text!="Awaiting approval" || ui.network.Text!=first)
                throw new Exception("Pending approval should open details.");
            SetNetworkView(key,first,first,"West office");ui.RefreshState();
            if(ui.state.Text!="Connected" || ui.active.Text!="West office" || ui.firstId.Text!="")
                throw new Exception("Missing connection details after joining.");
            Console.WriteLine("Passed first run, validation, queued join, retry, approval and connection details");
        }
        SetNetworkView(key,second,both,"East office");
        using(var ui=new ConnectClient()){
            ui.ShowInTaskbar=false;
            ui.Opacity=0;
            ui.Show();
            Application.DoEvents();
            var box=ui.network;
            if(box.Text!=second || box.SelectedIndex!=1 || ui.join.Enabled)
                throw new Exception("The active profile must be selected on startup.");
            if(ui.networkTitle.Text!="Current network ID" || !ui.tray.Text.Contains("East office") ||
                !ui.activeId.Text.Contains(second))throw new Exception("Missing current network details.");
            if(ui.check.Visible || box.Visible || ui.copyId.Visible || !ui.settingsButton.Visible || ui.check.FindForm()!=ui.settingsWindow)
                throw new Exception("Updates must only appear under Settings.");
            for(int attempt=0;attempt<2;attempt++){
                bool opened=false;
                using(var closeSettings=new Timer{Interval=100}){
                    closeSettings.Tick+=delegate{
                        closeSettings.Stop();
                        opened=ui.settingsWindow.Visible && ui.automatic.Visible && ui.source.Visible && ui.check.Visible &&
                            box.Visible && ui.copyId.Visible && box.Text==second;
                        ui.settingsWindow.Close();
                    };
                    closeSettings.Start();
                    ui.settingsButton.PerformClick();
                }
                if(!opened || ui.check.Visible || ui.settingsWindow.IsDisposed)
                    throw new Exception("Settings did not open or close cleanly.");
            }
            Console.WriteLine("Passed ID and update visibility and repeated Settings open and close");
            ui.settingsWindow.Show(ui);
            Application.DoEvents();
            box.Text="";
            ui.RefreshState();
            if(box.Text!="" || ui.join.Enabled)throw new Exception("Clearing the field must allow retyping.");
            box.Text="abc";
            box.Select(1,1);
            SetNetworkView(key,second,second,"East office","Syncing");
            ui.RefreshState();
            if(box.Text!="abc" || box.SelectionStart!=1 || box.SelectionLength!=1)
                throw new Exception("Profile refresh disrupted an edit.");
            box.Focus();
            if(!ui.settingsWindow.RestoreEdit() || box.Text!=second || ui.join.Enabled)
                throw new Exception("Escape did not restore the service profile.");
            SetNetworkView(key,second,both,"East office");
            ui.RefreshState();
            box.SelectedIndex=0;
            ui.RefreshState();
            if(box.Text!=first || !ui.join.Enabled || !ui.active.Text.Contains("East office"))
                throw new Exception("Picking a saved target changed the active network.");
            SetNetworkView(key,first,both,"West office");
            ui.RefreshState();
            if(box.Text!=first || ui.join.Enabled || !ui.active.Text.Contains("West office"))
                throw new Exception("The service-confirmed switch was not reflected.");
            SetNetworkView(key,second,both,"East office");
            ui.RefreshState();
            if(box.Text!=second || box.SelectedIndex!=1 || ui.join.Enabled)
                throw new Exception("An external switch with unchanged profiles was missed.");
            SetNetworkView(key,second,both,new string('x',64));
            ui.RefreshState();
            if(!ui.tray.Text.Contains(second) || ui.state.Text!="Connected")
                throw new Exception("Long network names must fall back to the ID in the tray.");
            SetNetworkView(key,"","","","Ready to join");
            ui.RefreshState();
            if(box.Text!="" || ui.join.Text!="Join network")throw new Exception("Stale network after unenrollment.");
            SetNetworkView(key,first,"","","Reconnecting");
            ui.RefreshState();
            if(box.Text!=first || ui.join.Enabled)throw new Exception("Missing profile list hid the active ID.");
            key.SetValue("View",new System.Web.Script.Serialization.JavaScriptSerializer().Serialize(
                new {status="Connected",network=first,profiles=both,name="West",address="192.0.2.2",
                    profile_names="{\"fedcba9876543210\":\"East\"}",duration="3661",latency="17",dns="2",routes="4",
                    time=DateTimeOffset.UtcNow.ToUnixTimeSeconds().ToString()}));
            ui.RefreshState();
            if(ui.names[second]!="East" || ui.duration.Text!="01:01:01" || ui.latency.Text!="17 ms" ||
                ui.dns.Text!="Split · 2" || ui.routes.Text!="4 applied" || !ui.copyIp.Enabled || !ui.copyId.Enabled)
                throw new Exception("Missing profile names, metrics or copy actions.");
            if(Command(new[]{"--disconnect"})!=0 || Read("ConnectionRequest")!="disconnect")throw new Exception("Disconnect request");
            key.DeleteValue("ConnectionRequest");
            SetNetworkView(key,first,both,"West","Disconnected");
            ui.RefreshState();
            if(ui.disconnect.Enabled || !ui.reconnect.Enabled || ui.copyIp.Enabled || ui.duration.Text!="—" || ui.routes.Text!="—")
                throw new Exception("Paused connection exposed stale details.");
            if(Command(new[]{"--reconnect"})!=0 || Read("ConnectionRequest")!="reconnect")throw new Exception("Reconnect request");
            key.DeleteValue("ConnectionRequest");
            for(int i=0;i<100;i++)ui.RecordEvent("Connected",i.ToString());
            if(ui.history.Count!=80)throw new Exception("Unbounded diagnostic history");
            Console.WriteLine("Passed named profiles, status, metrics, pause, resume and bounded logs");
        }
        Console.WriteLine("Passed active profile, edits, saved selection, switch and reconnect");
    }
    static Dictionary<string,string> ControlledView(params string[] changes){
        var view=new Dictionary<string,string>{{"status","Connected"},{"network","0123456789abcdef"},{"profiles","0123456789abcdef"},
            {"name","West office"},{"address","10.20.0.7"},{"route","Through a gateway"},{"peers","9"},{"latency","17"},{"dns","2"},{"routes","4"},
            {"duration","3661"},{"host","directory.example.net"},{"time",Now(0)},{"policy_until",Now(3600)},
            {"paths","[[\"nas\",\"direct\",\"9\",\"\"],[\"branch\",\"relay\",\"\",\"udp_blocked\"],[\"a\",\"none\",\"\",\"\"],[\"b\",\"none\",\"\",\"\"],[\"c\",\"none\",\"\",\"\"]]"},
            {"control_connected","1"},{"control_path","gateway"},{"control_gateway","eu-1.gw-example.net"},{"control_rtt","38"},
            {"control_since",Now(-3600)},{"control_checked",Now(-2)},{"control_direct_checked",Now(-9)},
            {"control_reason","timed_out"},{"control_recovery",""}};
        for(int i=0;i<changes.Length;i+=2)if(changes[i+1]==null)view.Remove(changes[i]);else view[changes[i]]=changes[i+1];
        return view;
    }
    static string Now(int offset){return (DateTimeOffset.UtcNow.ToUnixTimeSeconds()+offset).ToString();}
    static void Expect(bool ok,string what){if(!ok)throw new Exception(what);}
    // Nothing may overlap, leave its card or be cut off. A long name of a
    // network or gateway ends in an ellipsis and has a tooltip instead: Windows adds it to `active`.
    void CheckLayout(string label){
        foreach(Control owner in new Control[]{this,overview}){
            foreach(Control a in owner.Controls){
                if(!a.Visible || a.Text=="" && !(a is Panel))continue;
                Expect(owner.ClientRectangle.Contains(a.Bounds),label+": outside the window: "+a.Text);
                foreach(Control b in owner.Controls)
                    Expect(a==b || !b.Visible || b.Text=="" && !(b is Panel) || !a.Bounds.IntersectsWith(b.Bounds),label+": "+a.Text+" overlaps "+b.Text);
                bool wraps=a==footer;
                var room=TextRenderer.MeasureText(a.Text,a.Font,new Size(wraps?a.Width:Int32.MaxValue,Int32.MaxValue),
                    TextFormatFlags.NoPrefix|(wraps?TextFormatFlags.WordBreak:TextFormatFlags.SingleLine));
                Expect(a is Panel || room.Height<=a.Height && (room.Width<=a.Width || a==active || hints.GetToolTip(a).Contains(a.Text)),label+": cut off: "+a.Text);
            }
        }
    }
    static void TestController(RegistryKey key,string images){
        var json=new System.Web.Script.Serialization.JavaScriptSerializer();
        using(var ui=new ConnectClient()){
            ui.timer.Stop();
            ui.ShowInTaskbar=false;ui.Opacity=0;ui.Show();
            Action<string,Dictionary<string,string>> show=delegate(string image,Dictionary<string,string> data){
                key.SetValue("View",json.Serialize(data));
                ui.RefreshState();Application.DoEvents();
                ui.CheckLayout(image);
                if(images==null)return;
                using(var bmp=new System.Drawing.Bitmap(ui.Width,ui.Height)){
                    ui.DrawToBitmap(bmp,new Rectangle(Point.Empty,bmp.Size));
                    bmp.Save(System.IO.Path.Combine(images,image+".png"));
                }
            };
            show("gateway",ControlledView());
            Expect(ui.path.Text=="Through gateway eu-1.gw-example.net" && ui.pathRtt.Text=="38 ms" && ui.pathSeen.Text.StartsWith("Last answer ") &&
                ui.pathWhy.Text=="The direct address did not answer.","Gateway row: "+ui.path.Text+" / "+ui.pathWhy.Text);
            Expect(ui.peers.Text=="2 of 5 connected" && ui.deviceNote.Text=="1 direct, 1 relayed" && ui.latency.Text=="17 ms","Devices row: "+ui.peers.Text);
            show("gateway-unnamed",ControlledView("control_gateway","","control_reason","no_address"));
            Expect(ui.path.Text=="Through a ZenTrust gateway" && ui.pathWhy.Text=="No direct address is offered by this network.","Gateway without a name");
            var said=new HashSet<string>();
            foreach(string reason in new[]{"no_address","refused","unreachable","timed_out","wrong_identity","inside_tunnel","failed","unstable","from_a_later_version"}){
                show("reason-"+reason,ControlledView("control_reason",reason));
                Expect(ui.pathWhy.Text.Length>20 && !ui.pathWhy.Text.Contains("_") && said.Add(ui.pathWhy.Text),"Reason "+reason);
            }
            show("recovery",ControlledView("control_recovery","2/3"));
            Expect(ui.pathWhy.Text=="Direct path is back: check 2 of 3.","Recovery: "+ui.pathWhy.Text);
            show("lan",ControlledView("control_path","lan","control_gateway","","control_rtt","<1","control_reason",""));
            Expect(ui.path.Text=="Direct, private network" && ui.pathRtt.Text=="<1 ms" && ui.pathWhy.Text.StartsWith("On this path since "),"Private network");
            show("wan",ControlledView("control_path","wan","control_gateway","eu-1.gw-example.net"));
            Expect(ui.path.Text=="Direct, public address" && !ui.pathWhy.Text.Contains("did not answer"),"Public address");
            show("wan-recovery",ControlledView("control_path","wan","control_recovery","1/3"));
            Expect(ui.pathWhy.Text=="A better direct path is back: check 1 of 3.","Recovery on a direct path");
            show("enrolled",ControlledView("control_path","enrolled"));
            Expect(ui.path.Text=="Direct","Enrolled address");
            show("later",ControlledView("control_path","from_a_later_version"));
            Expect(ui.path.Text=="Connected","Path of a later version");
            string longest=new string('g',63)+"."+new string('w',63)+"."+new string('x',63)+".example.net";
            show("long-names",ControlledView("control_gateway",longest,"name",new string('n',180),"control_reason","wrong_identity"));
            Expect(ui.hints.GetToolTip(ui.path).Contains(longest) && ui.path.AutoEllipsis && ui.pathRtt.Text=="38 ms","Long gateway name");
            show("syncing",ControlledView("status","Syncing","control_connected","","control_rtt","","notice","Checking the latest network settings and applying DNS and routes…"));
            Expect(ui.path.Text=="Connecting…" && ui.pathRtt.Text=="" && ui.peers.Text=="—" && ui.ip.Text=="—","Syncing");

            // The installed service may be older than this window for a moment.
            show("older-service",ControlledView("route","Encrypted NAT tunnel","paths",null,"policy_until",null,"control_connected",null,"control_path",null,
                "control_gateway",null,"control_rtt",null,"control_since",null,"control_checked",null,"control_direct_checked",null,"control_reason",null,"control_recovery",null));
            Expect(ui.path.Text=="Encrypted NAT tunnel" && ui.pathRtt.Text+ui.pathSeen.Text+ui.pathWhy.Text=="" && ui.peers.Text=="9" && ui.deviceNote.Text=="" &&
                ui.Details().Contains("Connection    Encrypted NAT tunnel"),"Older service");
            show("no-devices",ControlledView("paths","[]"));
            Expect(ui.peers.Text=="None" && ui.deviceNote.Text=="","No devices: "+ui.peers.Text);
            Console.WriteLine("Passed controller paths, reasons, recovery, long names, device counts and an older service");

            string until=DateTimeOffset.FromUnixTimeSeconds(long.Parse(Now(3600))).LocalDateTime.ToString("g");
            string notice="The controller cannot be reached. Allowed devices stay reachable under the last signed policy until "+until+". ZenTrust keeps trying.";
            string[] lost={"status","Working offline","notice",notice,"duration",null,"control_connected","","control_rtt","","control_since","","control_checked",Now(-300)};
            show("offline",ControlledView(lost));
            Expect(ui.state.Text=="Working offline" && ui.lamp.ForeColor!=green && ui.lamp.ForeColor!=blue && ui.tray.Text.EndsWith("West office · Working offline"),"Offline state: "+ui.tray.Text);
            Expect(ui.path.Text=="Not reachable" && ui.pathRtt.Text=="" && ui.pathSeen.Text.StartsWith("Last answer ") && ui.pathWhy.Text.Contains(until),"Offline controller row");
            Expect(ui.ip.Text=="10.20.0.7" && ui.copyIp.Enabled && ui.peers.Text=="2 of 5 connected" && ui.viewPeers.Enabled && ui.peerList.Items.Count==5 &&
                ui.routes.Text=="4 applied" && ui.dns.Text=="Split · 2" && ui.latency.Text=="17 ms" && ui.duration.Text=="—","Offline hides what still works");
            Expect(ui.footer.Text==notice && ui.disconnect.Enabled && ui.reconnect.Enabled,"Offline notice");
            var restarted=ControlledView(lost);restarted.Remove("dns");restarted.Remove("routes");
            show("offline-restarted",restarted);
            Expect(ui.routes.Text=="Not checked" && ui.dns.Text=="Not checked","Unverified routes: "+ui.routes.Text);
            var blocked=ControlledView(lost);blocked["health"]="Access blocked · Disk encryption (failed)";
            show("offline-blocked",blocked);
            Expect(ui.state.Text=="Access blocked" && ui.footer.Text==blocked["health"] && ui.path.Text=="Not reachable","A health block must stay visible");
            blocked["health"]="Health warning · Disk encryption (failed)";
            show("offline-warning",blocked);
            Expect(ui.state.Text=="Working offline" && ui.footer.Text==notice && ui.Details().Contains("Health warning"),"A warning hid the offline state");
            var ended=ControlledView(lost);
            ended["status"]="Policy expired";ended["policy_until"]="";
            ended["notice"]="The last signed policy has expired. Access is paused until the controller is reached. ZenTrust keeps trying.";
            show("expired",ended);
            Expect(ui.state.Text=="Policy expired" && ui.path.Text=="Not reachable" && ui.ip.Text=="—" && ui.peers.Text=="—" && ui.routes.Text=="—" &&
                !ui.viewPeers.Enabled && !ui.copyIp.Enabled && ui.footer.Text.Contains("paused"),"Expired policy shows access");
            // The clock of this computer is wrong: the controller still answers.
            show("expired-answering",ControlledView("status","Policy expired","control_path","lan","policy_until","","duration",null,
                "notice","The last signed policy has expired and no newer one was accepted. Access is paused. Check the date and time of this computer."));
            Expect(ui.state.Text=="Policy expired" && ui.path.Text=="Direct, private network" && ui.pathWhy.Text=="The last signed policy has expired." &&
                ui.ip.Text=="—" && ui.peers.Text=="—" && ui.footer.Text.Contains("date and time"),"Expired policy while the controller answers");
            show("disconnected",ControlledView("status","Disconnected","control_connected",""));
            Expect(ui.path.Text=="—" && ui.pathWhy.Text+ui.pathSeen.Text+ui.pathRtt.Text=="" && ui.peers.Text=="—","Paused");
            var gone=ControlledView();gone["time"]=Now(-60);
            show("service-offline",gone);
            Expect(ui.state.Text=="Service offline" && ui.path.Text=="—" && ui.pathWhy.Text+ui.pathSeen.Text+ui.pathRtt.Text=="" && ui.peers.Text=="—" &&
                !ui.Details().Contains("On this path") && !ui.Details().Contains("38 ms"),"A stopped service looks connected");
            Console.WriteLine("Passed offline, expired, blocked, paused and stopped states");

            show("log-1",ControlledView());
            int count=ui.history.Count;
            string entry=ui.history.ToArray()[count-1];
            Expect(entry.Contains("Controller Through gateway eu-1.gw-example.net (The direct address did not answer)") && !entry.Contains("38"),"Log entry: "+entry);
            show("log-2",ControlledView("control_rtt","71","control_checked",Now(-1),"control_recovery","1/3","latency","30"));
            Expect(ui.history.Count==count,"Measurements must not fill the log");
            show("log-3",ControlledView("control_reason","refused"));
            Expect(ui.history.Count==count+1,"A new reason belongs in the log");
            show("log-4",ControlledView("control_recovery","2/3"));
            string details=ui.Details();
            foreach(string part in new[]{"Controller    Through gateway eu-1.gw-example.net","38 ms","Last answer    ","Why not direct    The direct address did not answer.",
                "check 2 of 3","Devices    2 of 5 connected","1 direct, 1 relayed","Best direct device latency    17 ms","Signed policy valid until    "})
                Expect(details.Contains(part),"Diagnostics lack "+part+"\r\n"+details);
            Expect(!details.Contains("Last tunnel session"),"Two times of the last session");
            Console.WriteLine("Passed diagnostics and session log");
        }
    }
    internal static int TestRestart(string images){
        if(!Key.StartsWith(@"SOFTWARE\ZenTrustUITest-"))return 1;
        using(var parent=Registry.CurrentUser.CreateSubKey(Key)){
            TestNetworkPicker(parent);
            TestController(parent,images);
            parent.SetValue("View","{\"status\":\"Connected\",\"time\":\""+DateTimeOffset.UtcNow.ToUnixTimeSeconds()+"\"}");
            if(Command(new[]{"--restart","cancel"})==0)return 2;
            using(var key=parent.CreateSubKey("PendingRestart",RegistryKeyPermissionCheck.ReadWriteSubTree,RegistryOptions.Volatile)){
                key.SetValue("Version",BuildInfo.Version);
                using(var ui=new ConnectClient())
                using(var click=new Timer{Interval=150}){
                    ui.prompted=true;
                    if(ui.check.Text!="Plan restart")return 3;
                    foreach(string status in new[]{"Reconnecting","Syncing","Connected"}){
                        parent.SetValue("View",new System.Web.Script.Serialization.JavaScriptSerializer().Serialize(
                            new {status=status,network="0123456789abcdef",address="192.0.2.1",
                                time=DateTimeOffset.UtcNow.ToUnixTimeSeconds().ToString()}));
                        ui.RefreshState();
                        if(ui.state.Text!=status || !ui.tray.Text.EndsWith(status))return 40;
                        if((ui.ip.Text=="192.0.2.1")!=(status=="Connected"))return 41;
                        if(status=="Syncing" && ui.lamp.ForeColor!=blue)return 42;
                    }
                    Console.WriteLine("Passed reconnect, syncing and connected labels, tray and address visibility");
                    string action="Later";
                    int tries=0;
                    click.Tick+=delegate{
                        if(++tries>50)Environment.Exit(4);
                        for(int i=0;i<Application.OpenForms.Count;i++){
                            var dialog=Application.OpenForms[i];
                            if(dialog.Text!="Finish updating ZenTrust Connect")continue;
                            foreach(Control child in dialog.Controls){
                                if(child is Button&&child.Text==action){
                                    click.Stop();
                                    ((Button)child).PerformClick();
                                    return;
                                }
                            }
                        }
                    };
                    click.Start();
                    ui.PlanRestart();
                    if(key.GetValue("Due")!=null)return 5;
                    action="Schedule restart";
                    click.Start();
                    ui.PlanRestart();
                    long due;
                    if(Restart(out due)==""||due<=DateTimeOffset.UtcNow.ToUnixTimeSeconds())return 6;
                    ui.RefreshState();
                    if(ui.check.Text!="Cancel restart")return 7;
                    if(Command(new[]{"--restart","cancel"})!=0||key.GetValue("Due")!=null)return 8;
                    if(Command(new[]{"--restart","0"})==0)return 9;
                    if(Command(new[]{"--restart",DateTimeOffset.UtcNow.AddDays(8).ToUnixTimeSeconds().ToString()})==0)return 10;
                    if(Command(new[]{"--restart","now"})!=0||Restart(out due)==""||Math.Abs(due-DateTimeOffset.UtcNow.ToUnixTimeSeconds())>3)return 11;
                    if(Command(new[]{"--restart","cancel"})!=0)return 12;
                    Console.WriteLine("Passed restart now, defer, schedule, cancellation and invalid times");
                }
            }
        }
        return 0;
    }
}
class RestartTest {
    [STAThread] public static int Main(string[] args){
        Application.EnableVisualStyles();
        return ConnectClient.TestRestart(args.Length==1?args[0]:null);
    }
}
