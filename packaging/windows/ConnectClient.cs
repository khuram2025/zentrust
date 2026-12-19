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
[assembly: AssemblyVersion(BuildInfo.Version)]

class ConnectClient : Form {
    static readonly string root = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),"ZenTrustConnect");
    static readonly string gateway=Path.Combine(root,"Gateway");
    static readonly Encoding utf=new UTF8Encoding(false);
    static readonly Color navy=Color.FromArgb(20,40,69),blue=Color.FromArgb(0,101,197);
    readonly Label state=new Label(),address=new Label(),message=new Label();
    readonly Button update = new Button();
    static string Hex(byte[] data){return BitConverter.ToString(data).Replace("-","").ToLowerInvariant();}
    static string Hash(byte[] data){using(var sha=SHA256.Create())return Hex(sha.ComputeHash(data));}
    static Dictionary<string,object> Parse(string text){return new JavaScriptSerializer().Deserialize<Dictionary<string,object>>(text);}
    static long Now(){return DateTimeOffset.UtcNow.ToUnixTimeSeconds();}
    static Dictionary<string,object> Read(string path){return Parse(File.ReadAllText(path));}
    static void Require(bool ok){if(!ok)throw new InvalidDataException();}
    static byte[] Fetch(string name,int max) {
        var cfg=Read(Path.Combine(gateway,"link.json"));
        string endpoint=(string)cfg["url"],id=(string)cfg["id"];
        var uri=new Uri(endpoint);
        Require(uri.Scheme=="https"&&uri.UserInfo==""&&uri.Query==""&&uri.Fragment=="");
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
    static Version Check(bool download) {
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
        Require(version.Revision==-1&&version.Build>=0&&version>=Version.Parse(BuildInfo.Version));
        long seq=Convert.ToInt64(m["sequence"]);
        Require(seq==version.Major*100000000L+version.Minor*100000L+version.Build&&version.Build<=65535&&version.Minor<=255&&version.Major<=255);
        if(!download||version==Version.Parse(BuildInfo.Version))return version;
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
    static void Apply(Version version) {
        Require(version>Version.Parse(BuildInfo.Version));
        string msi=Path.Combine(root,"Packages","ZenTrustConnect-"+version+".msi");
        Process.Start(new ProcessStartInfo(Path.Combine(Environment.SystemDirectory,"msiexec.exe"),
            "/i \""+msi+"\" /qn /norestart /L! \""+msi+".log\""){UseShellExecute=false});
    }
    void TextAt(Label l,string text,int x,int y,int w,int h,float size,Color color,bool bold) {
        l.Text=text;l.Bounds=new Rectangle(x,y,w,h);l.ForeColor=color;l.Font=new Font("Segoe UI",size,bold?FontStyle.Bold:FontStyle.Regular);
        Controls.Add(l);
    }
    void RefreshState(){
        try {
            var path=Path.Combine(root,"status.json");
            var info=Read(path);
            bool up=(string)info["state"]=="up"&& (DateTime.UtcNow-File.GetLastWriteTimeUtc(path)).TotalMinutes<6;
            state.Text=up?"Connected":"Waiting for connection";
            state.ForeColor=up?Color.FromArgb(0,123,101):navy;
            address.Text="Virtual IP    "+info["overlay_ip"]+"      •      Network    "+Read(Path.Combine(gateway,"link.json"))["network"];
        } catch(Exception){state.Text="Ready for enrollment";address.Text="An administrator must provision this device profile.";}
    }
    ConnectClient(){
        Text="ZenTrust Connect";ClientSize=new Size(585,340);BackColor=Color.White;
        FormBorderStyle=FormBorderStyle.FixedDialog;MaximizeBox=false;StartPosition=FormStartPosition.CenterScreen;
        TextAt(new Label(),"ZEN TRUST    /    NETWORK ACCESS",28,23,520,24,9,blue,true);
        TextAt(state,"Checking connection",27,60,540,47,22,navy,true);
        TextAt(address,"",30,118,540,32,11,navy,false);
        TextAt(new Label(),"Windows client and agent   "+BuildInfo.Version,30,180,510,30,12,navy,true);
        TextAt(message,"Check the signed lab release before updating.",30,214,526,41,10,navy,false);
        update.Text="Check for updates";update.Bounds=new Rectangle(30,264,196,42);
        update.BackColor=blue;update.ForeColor=Color.White;update.FlatStyle=FlatStyle.Flat;update.Font=new Font("Segoe UI",10,FontStyle.Bold);
        Controls.Add(update);
        update.Click+=async delegate {
            update.Enabled=false;message.Text="Checking release signature…";
            try {
                var v=await Task.Run(()=>Check(false));
                if(v==Version.Parse(BuildInfo.Version))message.Text="You have the current release.";
                else if(MessageBox.Show("Install version "+v+" now? Network access will briefly reconnect.","ZenTrust Connect",MessageBoxButtons.YesNo)==DialogResult.Yes) {
                    message.Text="Downloading and verifying…";
                    var next=await Task.Run(()=>Check(true));Require(next==v);Apply(v);Close();
                } else message.Text="Version "+v+" is available.";
            } catch(Exception){message.Text="No verified update available. Check your connection or contact your administrator.";}
            finally{update.Enabled=true;}
        };
        RefreshState();var timer=new Timer {Interval=4000};timer.Tick+=delegate{RefreshState();};timer.Start();
    }
    [STAThread] public static int Main(string[] args){
        ServicePointManager.SecurityProtocol=SecurityProtocolType.Tls12;
        try{
            Require(new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator));
            Application.EnableVisualStyles();
            if(args.Length==0){Application.Run(new ConnectClient());return 0;}
            if(args[0]=="--self-test"){using(var ui=new ConnectClient()){ui.CreateControl();ui.RefreshState();return ui.state.Text=="Connected"?0:3;}}
            if(args[0]=="--check"){Check(false);return 0;}
            if(args[0]=="--apply"){var v=Check(true);if(v>Version.Parse(BuildInfo.Version))Apply(v);return 0;}
            return 2;
        }catch(Exception e){return e is CryptographicException ? 11:e is WebException ? 12:e is InvalidDataException ? 13:14;}
    }
}
