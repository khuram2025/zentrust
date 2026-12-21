using System;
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
    internal static int TestRestart(){
        if(!Key.StartsWith(@"SOFTWARE\ZenTrustUITest-"))return 1;
        using(var parent=Registry.CurrentUser.CreateSubKey(Key)){
            TestNetworkPicker(parent);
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
    [STAThread] public static int Main(){
        Application.EnableVisualStyles();
        return ConnectClient.TestRestart();
    }
}
