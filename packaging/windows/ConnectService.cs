using System;
using System.Diagnostics;
using System.IO;
using System.ServiceProcess;
using System.Threading;
using System.Collections.Generic;
using System.Web.Script.Serialization;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Reflection;

[assembly: AssemblyVersion(BuildInfo.Version)]
class ConnectService : ServiceBase {
    static readonly string root = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),"ZenTrustConnect");
    static readonly string bin = AppDomain.CurrentDomain.BaseDirectory;
    readonly ManualResetEvent stop = new ManualResetEvent(false);
    Thread worker;
    static Process Launch(string name, string args) {
        return Process.Start(new ProcessStartInfo(Path.Combine(bin,name),args) {
            UseShellExecute=false,CreateNoWindow=true,WorkingDirectory=bin
        });
    }
    static void Close(Process p) {
        if(p==null)return;
        using(p) {
            try { if(!p.HasExited) {p.Kill();p.WaitForExit(5000);} }
            catch (InvalidOperationException) {}
        }
    }
    static void SecureProfile() {
        var acl = new DirectorySecurity();
        acl.SetAccessRuleProtection(true,false);
        var admins=new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid,null);
        var system=new SecurityIdentifier(WellKnownSidType.LocalSystemSid,null);
        acl.SetOwner(system);
        foreach(var sid in new[]{admins,system})
            acl.AddAccessRule(new FileSystemAccessRule(sid,FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit|InheritanceFlags.ObjectInherit,PropagationFlags.None,AccessControlType.Allow));
        if(!Directory.Exists(root))Directory.CreateDirectory(root,acl);
        var dir=new DirectoryInfo(root);
        if((dir.Attributes&FileAttributes.ReparsePoint)!=0)throw new IOException();
        var security=dir.GetAccessControl();
        var owner=security.GetOwner(typeof(SecurityIdentifier));
        if(!owner.Equals(system)&&!owner.Equals(admins))throw new UnauthorizedAccessException();
        foreach(FileSystemAccessRule r in security.GetAccessRules(true,true,typeof(SecurityIdentifier))) {
            if(r.AccessControlType==AccessControlType.Allow && !r.IdentityReference.Equals(system) &&
               !r.IdentityReference.Equals(admins))throw new UnauthorizedAccessException();
        }
    }
    void RunAgent() {
        while(!stop.WaitOne(0)) {
            Process link=null,node=null;
            try {
                SecureProfile();
                if(!File.Exists(Path.Combine(root,"enrolment.json"))) {stop.WaitOne(10000);continue;}
                link=Launch("ZenTrust.AgentLink.exe","");
                if(stop.WaitOne(900)||link.HasExited)continue;
                node=Launch("zt-node.exe","--state-dir \""+root+"\" --control-socket \\\\.\\pipe\\zt-connect up --tun-name ztp4 --port 41746 --port-mapping off --no-dns --no-auto-update");
                while(!stop.WaitOne(1500)&&!link.HasExited&&!node.HasExited) {}
            } catch (Exception e) {
                EventLog.WriteEntry("Profile unavailable: "+e.GetType().Name,EventLogEntryType.Warning);
            } finally {
                Close(node);Close(link);stop.WaitOne(3000);
            }
        }
    }
    protected override void OnStart(string[] args) {
        worker=new Thread(RunAgent){IsBackground=true};
        worker.Start();
    }
    protected override void OnStop() {
        stop.Set();
        if(worker!=null)worker.Join(12000);
    }
    protected override void OnShutdown(){OnStop();}
    public static void Main() {
        ServiceBase.Run(new ConnectService {ServiceName="ZenTrustConnect",CanShutdown=true});
    }
}
