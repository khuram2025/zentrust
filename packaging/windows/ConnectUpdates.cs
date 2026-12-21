using System;
using System.Runtime.InteropServices;
using System.IO;
using System.Net;
using Microsoft.Win32;
using System.Diagnostics;
using System.Collections.Generic;
using System.Web.Script.Serialization;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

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
    byte[] Internet(string name,int max) {
        var cfg=Read(Path.Combine(gateway,"link.json"));
        string endpoint=(string)cfg["url"],id=(string)cfg["id"];
        // Existing HA profiles use the original station gateway. Never send
        // one directory's station proof to the other.
        Require(endpoint=="https://zentryc.com/zt-cloud/v1"||endpoint=="https://zentryc.com/zt-lab/v1");
        var key=ProtectedData.Unprotect(File.ReadAllBytes(Path.Combine(gateway,"link.bin")),null,DataProtectionScope.LocalMachine);
        string path="/feed/agent/"+BuildInfo.Channel+"/"+name,stamp=Now().ToString(),nonce=Guid.NewGuid().ToString("N");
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

    static string Bin {get{return AppDomain.CurrentDomain.BaseDirectory;}}
    byte[] Controller(string name,int max) {
        // Reuse the agent's enrolled key and controller SPKI pin. No raw key
        // material crosses the process boundary, only the response body.
        var start=new ProcessStartInfo(Path.Combine(Bin,"zt-node.exe"),
            "--state-dir \""+root+"\" connect-feed "+name){
            UseShellExecute=false,CreateNoWindow=true,RedirectStandardOutput=true,WorkingDirectory=Bin};
        using(var child=Process.Start(start))
        using(var data=new MemoryStream()){
            child.StandardOutput.BaseStream.CopyTo(data);
            child.WaitForExit();
            if(child.ExitCode!=0)throw new IOException();
            Require(data.Length>0&&data.Length<=max);
            return data.ToArray();
        }
    }
    public sealed class Offer {
        public Version Version;
        public string Source, Digest;
        public int Size;
        public byte[] Raw, Signature;
    }

    internal static Offer Verify(byte[] raw,byte[] sig,string source) {
        var pub=File.ReadAllBytes(Path.Combine(Bin,"release.cer"));
        Require(Hash(pub)==BuildInfo.Signer);
        using(var cert=new X509Certificate2(pub))
        using(var rsa=cert.GetRSAPublicKey()){
            Require(cert.NotAfter.ToUniversalTime()>DateTime.UtcNow && cert.NotBefore.ToUniversalTime()<=DateTime.UtcNow);
            Require(rsa.VerifyData(raw,sig,HashAlgorithmName.SHA256,RSASignaturePadding.Pkcs1));
        }
        var m=Parse(utf.GetString(raw));
        Require((string)m["product"]=="zentrust-connect"&&(string)m["arch"]=="amd64"&&(string)m["channel"]==BuildInfo.Channel);
        long expiry=Convert.ToInt64(m["expires"]);
        Require(expiry>Now()&&expiry<=Now()+31*86400);
        var version=Version.Parse((string)m["version"]);
        Require(version.Revision==-1&&version.Build>=0&&version.ToString()==(string)m["version"]);
        long seq=Convert.ToInt64(m["sequence"]);
        Require(seq==version.Major*100000000L+version.Minor*100000L+version.Build&&version.Build<=65535&&version.Minor<=255&&version.Major<=255);
        int size=Convert.ToInt32(m["size"]);
        string digest=(string)m["sha256"];
        Require(size>0&&size<=64*1024*1024&&System.Text.RegularExpressions.Regex.IsMatch(digest,@"\A[0-9a-f]{64}\z"));
        return new Offer{Raw=raw,Signature=sig,Source=source,Version=version,Size=size,Digest=digest};
    }
    internal static Offer Choose(string mode,Func<string,Offer> get) {
        Require(mode==""||mode=="auto"||mode=="controller"||mode=="internet");
        Offer best=null;
        Exception failure=null;
        foreach(string source in new[]{"controller","internet"}){
            if(mode!=""&&mode!="auto"&&mode!=source)continue;
            try {
                var candidate=get(source);
                if(best==null||candidate.Version>best.Version)best=candidate;
            }catch(Exception e) {
                if(mode==source)throw;
                if(failure==null || !(failure is InvalidDataException))failure=e;
                Trace.TraceWarning("Connect feed {0}: {1}",source,e.GetType().Name);
            }
        }
        if(best==null)throw new IOException("No usable update source.",failure);
        return best;
    }
    byte[] Fetch(string source,string file,int max){
        return source=="controller"?Controller(file,max):Internet(file,max);
    }
    public Offer Check(string mode) {
        return Choose(mode,delegate(string source){
            return Verify(Fetch(source,"release.json",8192),Fetch(source,"release.sig",1024),source);
        });
    }

    [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)]
    struct FileInfoNative {
        public uint Size;
        [MarshalAs(UnmanagedType.LPWStr)] public string Path;
        public IntPtr Handle,Subject;
    }
    [StructLayout(LayoutKind.Sequential)]
    struct TrustData {
        public uint Size;
        public IntPtr Policy,Sip;
        public uint Ui,Revocation,Choice;
        public IntPtr File;
        public uint Action;
        public IntPtr State,Url;
        public uint Flags,Context;
        public IntPtr Settings;
    }
    [DllImport("wintrust.dll", ExactSpelling=true)]
    static extern int WinVerifyTrust(IntPtr hwnd,ref Guid action,ref TrustData data);

    internal static void Publisher(string path) {
        using(var signed=new X509Certificate2(X509Certificate.CreateFromSignedFile(path))){
            if(BuildInfo.Channel=="lab"){Require(Hash(signed.RawData)==BuildInfo.Signer);return;}
            Require(signed.GetNameInfo(X509NameType.SimpleName,false)=="Zentryc LLC");
            using(var current=new X509Certificate2(X509Certificate.CreateFromSignedFile(
                System.Reflection.Assembly.GetExecutingAssembly().Location)))
                Require(Hex(current.SubjectName.RawData)==Hex(signed.SubjectName.RawData));
        }
        // Generic Authenticode policy verifies the actual MSI digest, signing
        // chain, revocation and timestamp. Microsoft rotates the leaf.
        var file=new FileInfoNative{Size=(uint)Marshal.SizeOf(typeof(FileInfoNative)),Path=path};
        IntPtr ptr=Marshal.AllocHGlobal((int)file.Size);
        try {
            Marshal.StructureToPtr(file,ptr,false);
            var data=new TrustData{Size=(uint)Marshal.SizeOf(typeof(TrustData)),Ui=2,
                Choice=1,File=ptr,Flags=0x80,Action=1};
            var policy=new Guid("00AAC56B-CD44-11D0-8CC2-00C04FC295EE");
            int status=WinVerifyTrust(new IntPtr(-1),ref policy,ref data);
            data.Action=2;
            WinVerifyTrust(new IntPtr(-1),ref policy,ref data);
            Require(status==0);
        }finally{
            Marshal.DestroyStructure(ptr,typeof(FileInfoNative));
            Marshal.FreeHGlobal(ptr);
        }
    }
    internal static void ValidatePackage(Offer offer,string path){
        Require(new FileInfo(path).Length==offer.Size&&Hash(File.ReadAllBytes(path))==offer.Digest);
        Publisher(path);
    }
    internal static void CleanPackages(string profile){
        string packages=Path.Combine(profile,"Packages");
        if(!Directory.Exists(packages)||(File.GetAttributes(packages)&FileAttributes.ReparsePoint)!=0)return;
        foreach(var dir in new DirectoryInfo(packages).GetDirectories()){
            Guid id;
            if(!Guid.TryParseExact(dir.Name,"N",out id)||(dir.Attributes&FileAttributes.ReparsePoint)!=0
                ||dir.LastWriteTimeUtc>DateTime.UtcNow.AddDays(-7))continue;
            try{
                foreach(string file in new[]{"ConnectService.exe","release.cer","release.json","release.sig","agent.msi","agent.msi.log"})
                    File.Delete(Path.Combine(dir.FullName,file));
                dir.Delete(false);
            }catch(IOException){}catch(UnauthorizedAccessException){}
        }
    }
    public string Stage(Offer offer) {
        Require(offer.Version>Version.Parse(BuildInfo.Version));
        var data=Fetch(offer.Source,"agent.msi",offer.Size);
        Require(data.Length==offer.Size&&Hash(data)==offer.Digest);
        string folder=Path.Combine(root,"Packages");
        Directory.CreateDirectory(folder);
        Require((new DirectoryInfo(folder).Attributes&FileAttributes.ReparsePoint)==0);
        string job=Path.Combine(folder,Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(job);
        string msi=Path.Combine(job,"agent.msi");
        File.WriteAllBytes(msi,data);
        ValidatePackage(offer,msi);
        File.WriteAllBytes(Path.Combine(job,"release.json"),offer.Raw);
        File.WriteAllBytes(Path.Combine(job,"release.sig"),offer.Signature);
        foreach(string file in new[]{"release.cer","ConnectService.exe"})
            File.Copy(Path.Combine(Bin,file),Path.Combine(job,file));
        return job;
    }

    // The MSI stops and replaces the service. Its private copy survives the
    // stop and can reliably collect the final Windows Installer exit code.
    public static Process Apply(string job) {
        return Process.Start(new ProcessStartInfo(Path.Combine(job,"ConnectService.exe"),"--install"){
            WorkingDirectory=job,UseShellExecute=false,CreateNoWindow=true});
    }
    public const string RestartKey=@"SOFTWARE\ZenTrust\Connect\PendingRestart";
    internal static bool NeedsRestart(int code){return code==3010||code==1641;}
    public static int Install(){
        string msi=Path.Combine(Bin,"agent.msi");
        int code=1603;
        try {
            var offer=Verify(File.ReadAllBytes(Path.Combine(Bin,"release.json")),
                File.ReadAllBytes(Path.Combine(Bin,"release.sig")),"staged");
            // Refuse an old staged job if a later update has already landed.
            string installed=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
                "ZenTrust Connect","ConnectService.exe");
            var live=System.Reflection.AssemblyName.GetAssemblyName(installed).Version;
            Require(offer.Version>Version.Parse(BuildInfo.Version)&&offer.Version>live);
            ValidatePackage(offer,msi);
            using(var installer=Process.Start(new ProcessStartInfo(Path.Combine(Environment.SystemDirectory,"msiexec.exe"),
                "/i \""+msi+"\" /qn /norestart REBOOT=ReallySuppress /L! \""+msi+".log\""){UseShellExecute=false})){
                installer.WaitForExit();code=installer.ExitCode;
            }
            if(NeedsRestart(code)){
                using(var key=Registry.LocalMachine.CreateSubKey(RestartKey,RegistryKeyPermissionCheck.ReadWriteSubTree,RegistryOptions.Volatile))
                    key.SetValue("Version",offer.Version.ToString());
            }
        }catch(Exception){code=1603;}
        using(var k=Registry.LocalMachine.CreateSubKey(@"SOFTWARE\ZenTrust\Connect")){
            k.SetValue("UpdateStatus",NeedsRestart(code)?"Restart required to finish updating.":
                code==0?"Update installed.":"Installation failed ("+code+"). Try again later.");
            k.SetValue("InstallCode",code);
        }
        return code;
    }
}
