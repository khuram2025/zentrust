using System;
using System.IO;
using System.Reflection;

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
        Console.WriteLine("Verified "+version+" package, bad signature, digest, wrong publisher and restart handling");
    }
}
