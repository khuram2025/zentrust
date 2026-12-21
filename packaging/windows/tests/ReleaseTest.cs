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
