using System;
using System.Windows.Forms;
using Microsoft.Win32;

static class BuildInfo { public const string Version="1.0.0"; }

sealed partial class ConnectClient {
    internal static int TestRestart(){
        if(!Key.StartsWith(@"SOFTWARE\ZenTrustUITest-"))return 1;
        using(var parent=Registry.CurrentUser.CreateSubKey(Key)){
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
