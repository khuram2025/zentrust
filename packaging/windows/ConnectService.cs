using System;
using System.Text;
using System.Net;
using System.Security.Cryptography;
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
    const string endpoint="https://zentryc.com/zt-cloud/v1";
    static readonly UTF8Encoding utf=new UTF8Encoding(false);
    static void SetStatus(string value) {
        File.WriteAllText(Path.Combine(root,"join-status.txt"), value,utf);
    }
    static void Join(string network) {
        if(!System.Text.RegularExpressions.Regex.IsMatch(network,@"\A[a-f0-9]{16}\z"))
            throw new InvalidDataException();
        ServicePointManager.SecurityProtocol=SecurityProtocolType.Tls12;
        SetStatus("Looking up the network…");
        var gateway=Path.Combine(root,"Gateway");
        Directory.CreateDirectory(gateway);
        var serializer=new JavaScriptSerializer { MaxJsonLength=4096 };
        var req=(HttpWebRequest)WebRequest.Create(endpoint+"/join");
        req.Method="POST";req.AllowAutoRedirect=false;req.Proxy=null;
        req.ContentType="application/json";req.Timeout=12000;req.ReadWriteTimeout=12000;
        byte[] body=utf.GetBytes(serializer.Serialize(new {network=network,version=BuildInfo.Version}));
        using(var stream=req.GetRequestStream())stream.Write(body,0,body.Length);
        Dictionary<string,string> cfg;
        using(var res=req.GetResponse())
        using(var stream=new StreamReader(res.GetResponseStream(),utf)) {
            char[] buf=new char[4097];int n=stream.ReadBlock(buf,0,buf.Length);
            if(n>=buf.Length)throw new InvalidDataException();
            cfg=serializer.Deserialize<Dictionary<string,string>>(new string(buf,0,n));
        }
        if(cfg["network"]!=network || !System.Text.RegularExpressions.Regex.IsMatch(cfg["pin"],@"\Asha256/[A-Za-z0-9+/]{43}=\z")
          || !System.Text.RegularExpressions.Regex.IsMatch(cfg["id"],@"\A[a-f0-9]{32}\z") || cfg["key"].Length!=64)
            throw new InvalidDataException();
        byte[] key=new byte[32];
        for(int i=0;i<32;i++)key[i]=Convert.ToByte(cfg["key"].Substring(i*2,2),16);
        File.WriteAllBytes(Path.Combine(gateway,"link.bin"),ProtectedData.Protect(key,null,DataProtectionScope.LocalMachine));
        File.Delete(Path.Combine(gateway,"epoch"));
        File.WriteAllText(Path.Combine(gateway,"link.json"),serializer.Serialize(new {
            id=cfg["id"],network=network,url=endpoint,direct="",listen="41843",pin=cfg["pin"]
        }),utf);
        SetStatus("Verifying the controller and requesting approval…");
        Process bridge=Launch("ZenTrust.AgentLink.exe","");
        try {
            if(bridge.WaitForExit(1200))throw new IOException();
            var start=new ProcessStartInfo(Path.Combine(bin,"zt-node.exe"),
                "--state-dir \""+root+"\" connect --bridge-port 41843 --bridge-pin "+cfg["pin"]){
                UseShellExecute=false,CreateNoWindow=true,WorkingDirectory=bin,RedirectStandardInput=true};
            using(var child=Process.Start(start)){
                child.StandardInput.WriteLine(network);child.StandardInput.Close();
                if(!child.WaitForExit(40000)){child.Kill();throw new System.TimeoutException();}
                if(child.ExitCode!=0)throw new IOException();
            }
            SetStatus("Request sent. Ask your administrator to approve this device and its membership.");
        } finally {Close(bridge);}
    }
    void RunAgent() {
        while(!stop.WaitOne(0)) {
            Process link=null,node=null;
            try {
                SecureProfile();
                if(!File.Exists(Path.Combine(root,"enrolment.json"))) {
                    var request=Path.Combine(root,"join.txt");
                    if(File.Exists(request)){
                        try {Join(File.ReadAllText(request,utf));}
                        catch(WebException e){SetStatus("Unable to reach the network. Check discovery and HTTPS. ("+e.Status+")");}
                        catch(Exception e){SetStatus("Join failed. Verify the ID and retry. ("+e.GetType().Name+")");}
                        finally {File.Delete(request);}
                    }
                    stop.WaitOne(1500);continue;
                }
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
