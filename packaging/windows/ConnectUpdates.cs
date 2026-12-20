using System;
using System.Drawing;
using System.IO;
using System.Net;
using System.Windows.Forms;
using System.Diagnostics;
using System.Collections.Generic;
using System.Web.Script.Serialization;
using System.Threading.Tasks;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using System.Text;
using System.Reflection;
internal class ConnectUpdates {
    readonly string root, gateway;
    static readonly Encoding utf=new UTF8Encoding(false);
    public ConnectUpdates(string profile){root=profile;gateway=Path.Combine(profile,"Gateway");}
    static string Hex(byte[] data){return BitConverter.ToString(data).Replace("-","").ToLowerInvariant();}
    static string Hash(byte[] data){using(var sha=SHA256.Create())return Hex(sha.ComputeHash(data));}
    static Dictionary<string,object> Parse(string text){return new JavaScriptSerializer().Deserialize<Dictionary<string,object>>(text);}
    static long Now(){return DateTimeOffset.UtcNow.ToUnixTimeSeconds();}
    static Dictionary<string,object> Read(string path){return Parse(File.ReadAllText(path));}
    static void Require(bool ok){if(!ok)throw new InvalidDataException();}
    byte[] Fetch(string name,int max) {
        var cfg=Read(Path.Combine(gateway,"link.json"));
        string endpoint=(string)cfg["url"],id=(string)cfg["id"];
        var uri=new Uri(endpoint);
        Require(uri.Host=="zentryc.com" && uri.IsDefaultPort && uri.Scheme=="https"&&uri.UserInfo==""&&uri.Query==""&&uri.Fragment=="");
        var key=ProtectedData.Unprotect(File.ReadAllBytes(Path.Combine(gateway,"link.bin")),null,DataProtectionScope.LocalMachine);
        string path="/feed/agent/lab/"+name,stamp=Now().ToString(),nonce=Guid.NewGuid().ToString("N");
        string signed=String.Join("\n","ZT1",id,stamp,nonce,"GET",path,Hash(new byte[0]));
        var req=(HttpWebRequest)WebRequest.Create(endpoint+path);
        req.Timeout=45000;req.ReadWriteTimeout=45000;req.AllowAutoRedirect=false;req.Proxy=null;
        req.Headers["X-ZT-ID"]=id;req.Headers["X-ZT-Time"]=stamp;req.Headers["X-ZT-Nonce"]=nonce;
        using(var mac=new HMACSHA256(key))req.Headers["X-ZT-Proof"]=Hex(mac.ComputeHash(utf.GetBytes(signed)));
        using(var res=(HttpWebResponse)req.GetResponse())
        using(var stream=res.GetResponseStream())
        using(var dest=new MemoryStream()){
            Require(res.StatusCode==HttpStatusCode.OK&&res.ContentLength<=max);
            byte[] bytes=new byte[32768]; int n;
            while((n=stream.Read(bytes,0,bytes.Length))!=0){Require(dest.Length+n<=max);dest.Write(bytes,0,n);}
            return dest.ToArray();
        }
    }
    public Version Check(bool download) {
        var raw=Fetch("release.json",8192);
        var sig=Fetch("release.sig",1024);
        var pub=File.ReadAllBytes(Path.Combine(AppDomain.CurrentDomain.BaseDirectory,"release.cer"));
        Require(Hash(pub)==BuildInfo.Signer);
        using(var cert=new X509Certificate2(pub))
        using(var rsa=cert.GetRSAPublicKey()){
            Require(cert.NotAfter.ToUniversalTime()>DateTime.UtcNow && cert.NotBefore.ToUniversalTime()<=DateTime.UtcNow);
            Require(rsa.VerifyData(raw,sig,HashAlgorithmName.SHA256,RSASignaturePadding.Pkcs1));
        }
        var m=Parse(utf.GetString(raw));
        Require((string)m["product"]=="zentrust-connect"&&(string)m["arch"]=="amd64"&&(string)m["channel"]=="lab");
        long expiry=Convert.ToInt64(m["expires"]);
        Require(expiry>Now()&&expiry<=Now()+31*86400);
        var version=Version.Parse((string)m["version"]);
        Require(version.Revision==-1&&version.Build>=0);
        long seq=Convert.ToInt64(m["sequence"]);
        Require(seq==version.Major*100000000L+version.Minor*100000L+version.Build&&version.Build<=65535&&version.Minor<=255&&version.Major<=255);
        if(!download||version<=Version.Parse(BuildInfo.Version))return version;
        byte[] data=Fetch("agent.msi",64*1024*1024);
        Require(data.Length==Convert.ToInt32(m["size"])&&Hash(data)==(string)m["sha256"]);
        string folder=Path.Combine(root,"Packages");
        Directory.CreateDirectory(folder);
        Require((new DirectoryInfo(folder).Attributes&FileAttributes.ReparsePoint)==0);
        string msi=Path.Combine(folder,"ZenTrustConnect-"+version+".msi");
        if(!File.Exists(msi)) {
            string tmp=Path.Combine(folder,Guid.NewGuid().ToString("N")+".tmp");
            File.WriteAllBytes(tmp,data);File.Move(tmp,msi);
        }
        Require(Hash(File.ReadAllBytes(msi))==(string)m["sha256"]);
        using(var signed=new X509Certificate2(X509Certificate.CreateFromSignedFile(msi)))
            Require(Hash(signed.RawData)==BuildInfo.Signer);
        return version;
    }
    public Process Apply(Version version) {
        Require(version>Version.Parse(BuildInfo.Version));
        string msi=Path.Combine(root,"Packages","ZenTrustConnect-"+version+".msi");
        return Process.Start(new ProcessStartInfo(Path.Combine(Environment.SystemDirectory,"msiexec.exe"),
            "/i \""+msi+"\" /qn /norestart /L! \""+msi+".log\""){UseShellExecute=false});
    }
}
