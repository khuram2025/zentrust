using System;
using System.IO;
using System.Reflection;
using System.Collections.Generic;

class ReleaseTest {
    static Type type=Assembly.LoadFrom(Path.Combine(AppDomain.CurrentDomain.BaseDirectory,"ConnectService.exe")).GetType("ConnectUpdates");
    static object Call(string name,params object[] args){
        return type.GetMethod(name,BindingFlags.Static|BindingFlags.NonPublic).Invoke(null,args);
    }
    static void Reject(Action test){
        try{test();}
        catch(TargetInvocationException e){
            if(e.InnerException is InvalidDataException)return;
            throw;
        }
        throw new Exception("Invalid release accepted");
    }
    static void Main(string[] args){
        string dir=args[0];
        var raw=File.ReadAllBytes(Path.Combine(dir,"release.json"));
        var sig=File.ReadAllBytes(Path.Combine(dir,"release.sig"));
        var offer=Call("Verify",raw,sig,"internet");
        var version=offer.GetType().GetField("Version").GetValue(offer);
        var file=Path.Combine(dir,"ZenTrustConnect-"+version+".msi");
        Call("ValidatePackage",offer,file);
        sig[0]^=1;
        Reject(()=>Call("Verify",raw,sig,"internet"));
        offer.GetType().GetField("Digest").SetValue(offer,new string('0',64));
        Reject(()=>Call("ValidatePackage",offer,file));
        Reject(()=>Call("Publisher",Path.Combine(dir,"bin","wintun.dll")));
        foreach(int code in new[]{0,1603,1618,1641,3010})
            if((bool)Call("NeedsRestart",code)!=(code==1641||code==3010))throw new Exception("Restart policy failed");
        var ready=type.Assembly.GetType("ConnectService").GetMethod("Ready",BindingFlags.NonPublic|BindingFlags.Static);
        Func<string,string,bool,bool> connected=(current,received,applied)=>
            (bool)ready.Invoke(null,new object[]{current,received,applied});
        if(connected("","",true)||connected("next","old",true)||connected("next","",true)||
            connected("next","next",false)||!connected("next","next",true))
            throw new Exception("Stale or unapplied settings must never report Connected");
        Console.WriteLine("Verified offline, cached, stale, applying and live session readiness");
        var service=type.Assembly.GetType("ConnectService");
        var flags=BindingFlags.NonPublic|BindingFlags.Static;
        var summary=service.GetMethod("HealthSummary",flags);
        var issue=new Dictionary<string,object>{{"name","Browser\nversion"},{"outcome","fail"},{"grace_until",2000000000}};
        var row=new Dictionary<string,object>{{"network_id","aa"},{"status","healthy"},{"consequence","warn"}};
        var data=new Dictionary<string,object>();
        Func<string,string> health=id=>(string)summary.Invoke(null,new object[]{data,id});
        if(health("aa")!="")throw new Exception("Legacy map");
        data["health"]=new object[]{row};
        if(health("bb")!=""||health("aa")!="Healthy")throw new Exception("Health network scope");
        row["checks"]=new object[]{issue};
        if(!health("aa").StartsWith("Health warning")||!health("aa").Contains("Browser version (failed)")||
           !health("aa").Contains("grace ends"))throw new Exception("Grace warning");
        issue.Remove("grace_until");
        row["consequence"]="block_network";
        if(!health("aa").StartsWith("Access blocked")||health("aa").Contains("grace ends"))throw new Exception("Block");
        row["consequence"]="quarantine";
        if(!health("aa").StartsWith("Quarantined"))throw new Exception("Quarantine");
        row["consequence"]="remediation";
        if(!health("aa").StartsWith("Remediation only"))throw new Exception("Remediation");
        Console.WriteLine("Verified network health, legacy, grace and access feedback");
        var measure=service.GetMethod("BestLatency",flags);
        var peers=new List<object>{new Dictionary<string,object>()};
        if((string)measure.Invoke(null,new object[]{peers})!="")throw new Exception("Missing sample displayed as latency");
        peers.Add(new Dictionary<string,object>{{"direct_rtt_us",99300}});
        peers.Add(new Dictionary<string,object>{{"direct_rtt_us",8001}});
        if((string)measure.Invoke(null,new object[]{peers})!="9")throw new Exception("Incorrect direct RTT");
        var peerRows=service.GetMethod("PeerRows",flags);
        peers.Clear();
        peers.Add(new Dictionary<string,object>{{"name","near\n"},{"path","direct 192.0.2.9:41641"},{"direct_rtt_us",8001},{"handshake_age_secs",30}});
        peers.Add(new Dictionary<string,object>{{"name","far"},{"path","relay"},{"relay_reason","udp_blocked"},{"handshake_age_secs",30}});
        peers.Add(new Dictionary<string,object>{{"name","away"},{"path","relay"},{"relay_reason","no_response"}});
        var listed=(string)peerRows.Invoke(null,new object[]{peers});
        if(listed!="[[\"near\",\"direct\",\"9\",\"\"],[\"far\",\"relay\",\"\",\"udp_blocked\"],[\"away\",\"none\",\"\",\"no_response\"]]")
            throw new Exception("Peer list "+listed);
        if((string)peerRows.Invoke(null,new object[]{null})!="[]")throw new Exception("Missing peers");
        Console.WriteLine("Verified peer list without addresses");
        var failure=service.GetMethod("UpdateFailure",flags);
        var reason=(string)failure.Invoke(null,new object[]{new IOException("private path",new InvalidDataException("private response"))});
        if(reason.Contains("private")||!reason.Contains("verification"))throw new Exception("Update failure classification");
        Console.WriteLine("Verified direct latency, missing samples and sanitized update diagnostics");
        var migration=type.Assembly.GetType("TrayUpgrade").GetMethod("Legacy",BindingFlags.NonPublic|BindingFlags.Static);
        Func<string,bool> legacy=v=>(bool)migration.Invoke(null,new object[]{"{\"version\":\""+v+"\"}"});
        if(!legacy("0.0.40")||!legacy("0.0.48")||legacy("")||legacy("bad")||
           legacy("0.0.49")||legacy(version.ToString())||legacy("99.0.0"))
            throw new Exception("Tray compatibility upgrade scope");
        Console.WriteLine("Verified legacy tray upgrade scope and same-version restart exclusion");
        var dns=type.Assembly.GetType("ConnectService").GetMethod("DnsPlan",BindingFlags.NonPublic|BindingFlags.Static);
        const string network="0123456789abcdef";
        var rows=new Dictionary<string,object>{{"corp.example","10.0.0.53"}};
        var state=new Dictionary<string,object>{{"split_dns",new Dictionary<string,object>{{network,rows}}}};
        Func<string,string> plan=id=>(string)dns.Invoke(null,new object[]{state,id});
        if(plan("ffffffffffffffff")!="{}"||!plan(network).Contains("10.0.0.53"))throw new Exception("DNS network scope");
        foreach(string invalid in new[]{".","*.example","a..test","local","corp.local","x.zentryc.com","zentryc.com","1.2.3.4","a'.test"}){
            rows.Clear();rows.Add(invalid,"10.0.0.53");Reject(()=>plan(network));
        }
        foreach(string server in new[]{"::1","0.0.0.0","127.0.0.1","169.254.0.1","100.100.100.100","255.255.255.255","10.0.0.1,10.0.0.2"}){
            rows.Clear();rows.Add("corp.example",server);Reject(()=>plan(network));
        }
        rows.Clear();
        for(int i=0;i<17;i++)rows.Add("host"+i+".example","10.0.0.53");
        Reject(()=>plan(network));
        Console.WriteLine("Verified active DNS profile, domain validation, server validation and rule limit");
        Console.WriteLine("Verified "+version+" package, bad signature, digest, wrong publisher and restart handling");
    }
}
