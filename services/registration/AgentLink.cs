// Lab adapter for the existing Rust agent. Its TLS and map pins remain unchanged.
using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Net.WebSockets;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Web.Script.Serialization;

#if CONNECT_PACKAGE
[assembly: System.Reflection.AssemblyVersion(BuildInfo.Version)]
#endif

class AgentLink {
    static string dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),"ZenTrustConnect","Gateway");
    static readonly Encoding utf = new UTF8Encoding(false);
    static readonly SemaphoreSlim slots = new SemaphoreSlim(8,8);
    static byte[] key;
    static string id, network, pin, baseUri, directAddress;
    static int listen;
    static string controller;
    static volatile string[] directories;
    static long directRetry;

    // Only an authenticated primary reply can update this cache. Regional
    // requests use a different, origin-bound station credential.
    static bool automatic;
    static string CachePath(){return Path.Combine(dir,"regions.json");}
    internal static string[] ValidateRegions(string[] urls){
        if(urls==null || urls.Length>3)throw new InvalidDataException();
        var list=new List<string>();
        foreach(var u in urls){
            if(!TrustedRegion(u)||!u.StartsWith("https://gw-",StringComparison.Ordinal)||list.Contains(u))
                throw new InvalidDataException();
            list.Add(u);
        }
        return list.ToArray();
    }
    static void ApplyRegions(string[] urls,bool save){
        var targets=new List<string>{baseUri};
        targets.AddRange(ValidateRegions(urls));
        lock(monitor){
            if(save && directories!=null && String.Join(",",directories)==String.Join(",",targets))return;
            directories=targets.ToArray();
            if(save)try{
                var cache=CachePath();
                File.WriteAllText(cache+".new",new JavaScriptSerializer().Serialize(urls),utf);
                if(File.Exists(cache))File.Replace(cache+".new",cache,null);
                else File.Move(cache+".new",cache);
            }catch(IOException){}
        }
    }
    internal static bool TrustedRegion(string url){
        return url!=null && System.Text.RegularExpressions.Regex.IsMatch(url,
            @"\Ahttps://[a-z][a-z0-9-]{0,30}\.zentryc\.com/zt-cloud/v1\z");
    }

    internal sealed class PathChoice {
        public string Directory,Mode,Candidate;
        public PathChoice(string address,string mode){Directory=address;Mode=mode;}
    }
    static bool preferDirect;
    static readonly Dictionary<string,long> retryAt=new Dictionary<string,long>();
    static async Task<PathChoice> CheckedDirectory(string endpoint){
        // Race every usable route. A responding directory with a broken
        // session path gets a short penalty, but remains a last resort.
        try {
            long until;
            lock(monitor)retryAt.TryGetValue(endpoint,out until);
            if(until>Now())await Task.Delay(900);
            return await Resolve(endpoint);
        }
        catch(Exception){return null;}
    }
    internal static async Task<PathChoice> FirstVerified(List<Task<PathChoice>> waiting){
        while(waiting.Count>0){
            var first=await Task.WhenAny(waiting);
            waiting.Remove(first);
            var result=await first;
            if(result!=null)return result;
        }
        throw new IOException("No verified directory is reachable");
    }
    static List<Task<PathChoice>> Candidates(){
        var candidates=new List<Task<PathChoice>>();
        foreach(var endpoint in directories)candidates.Add(CheckedDirectory(endpoint));
        return candidates;
    }
    // Never send any agent bytes until a path is selected. After that the
    // pinned Rust TLS client must re-dial on failure, without replay.
    internal static async Task<TcpClient> OpenDirect(string address){
        Uri uri;
        if(!Uri.TryCreate(address,UriKind.Absolute,out uri)||uri.Scheme!="https"||uri.Port!=8443||
            uri.AbsolutePath!="/"||uri.UserInfo!=""||uri.Query!=""||uri.Fragment!="")throw new InvalidDataException();
        var tcp=new TcpClient();
        try{
            var attempt=tcp.ConnectAsync(uri.Host,uri.Port);
            if(await Task.WhenAny(attempt,Task.Delay(1500))!=attempt)throw new TimeoutException();
            await attempt;
            return tcp;
        }catch{
            tcp.Dispose();
            throw;
        }
    }
    static long high;
    static readonly object monitor = new object();
    static string Hex(byte[] v) { return BitConverter.ToString(v).Replace("-","").ToLowerInvariant(); }
    static string Hash(string s) { using(var sha=SHA256.Create()) return Hex(sha.ComputeHash(utf.GetBytes(s))); }
    static string Mac(string endpoint,string s) {
        byte[] used=key;
        if(automatic && endpoint!=baseUri){
            using(var derive=new HMACSHA256(key))used=derive.ComputeHash(utf.GetBytes("ZT-REGION-1\n"+endpoint));
        }
        using(var mac=new HMACSHA256(used))return Hex(mac.ComputeHash(utf.GetBytes(s)));
    }
    static long Now() { return (long)(DateTime.UtcNow - new DateTime(1970,1,1)).TotalSeconds; }
    static Dictionary<string,string> Headers(string endpoint,string method,string path,string body) {
        string nonce=Guid.NewGuid().ToString("N"), stamp=Now().ToString();
        string msg=String.Join("\n","ZT1",id,stamp,nonce,method,path,Hash(body));
        return new Dictionary<string,string>{{"X-ZT-ID",id},{"X-ZT-Time",stamp},{"X-ZT-Nonce",nonce},{"X-ZT-Proof",Mac(endpoint,msg)}};
    }
    static bool Equal(string a,string b) {
        if(a==null || b==null || a.Length!=b.Length)return false;
        int diff=0;
        for(int i=0;i<a.Length;i++)diff|=a[i]^b[i];
        return diff==0;
    }
    internal static string PublicCandidate(string value){
        // Only canonical public IPv4 literals on the device port. No DNS
        // redirects or management, loopback, multicast or link-local targets.
        Uri uri;
        IPAddress ip;
        if(!Uri.TryCreate(value,UriKind.Absolute,out uri)||!IPAddress.TryParse(uri.Host,out ip)
           ||ip.AddressFamily!=AddressFamily.InterNetwork||value!="https://"+ip+":8443")return null;
        var b=ip.GetAddressBytes();
        if(b[0]==0||b[0]==10||b[0]==127||b[0]>=224||
            (b[0]==100&&b[1]>=64&&b[1]<=127)||(b[0]==169&&b[1]==254)||
            (b[0]==172&&b[1]>=16&&b[1]<=31)||
            (b[0]==192&&(b[1]==168||b[1]==0||(b[1]==88&&b[2]==99)))||
            (b[0]==198&&(b[1]==18||b[1]==19||(b[1]==51&&b[2]==100)))||
            (b[0]==203&&b[1]==0&&b[2]==113))return null;
        return value;
    }
    static async Task<PathChoice> Resolve(string directory) {
        string body="{\"network\":\""+network+"\"}";
        var headers=Headers(directory,"POST","/resolve",body);
        var request=(HttpWebRequest)WebRequest.Create(directory+"/resolve");
        request.Method="POST";request.ContentType="application/json";
        request.AllowAutoRedirect=false;request.Proxy=null;
        foreach(var h in headers)request.Headers[h.Key]=h.Value;
        var bytes=utf.GetBytes(body);request.ContentLength=bytes.Length;
        using(var timeout=new CancellationTokenSource(8500))
        using(timeout.Token.Register(request.Abort)) {
            using(var stream=await request.GetRequestStreamAsync())await stream.WriteAsync(bytes,0,bytes.Length);
            using(var response=(HttpWebResponse)await request.GetResponseAsync()) {
                if(response.StatusCode!=HttpStatusCode.OK||response.ContentLength>4096)throw new InvalidDataException();
                string data;
                using(var reader=new StreamReader(response.GetResponseStream(),utf))data=await reader.ReadToEndAsync();
                if(data.Length>4096||!Equal(Mac(directory,"ZT1-response\n"+headers["X-ZT-Nonce"]+"\n"+data),response.Headers["X-ZT-Reply"]))throw new InvalidDataException();
                var m=new JavaScriptSerializer().Deserialize<Dictionary<string,object>>(data);
                long expiry=Convert.ToInt64(m["expires"]), epoch=Convert.ToInt64(m["epoch"]);
                if((string)m["network"]!=network||(string)m["pin_digest"]!=pin||expiry<=Now()||expiry>Now()+210)throw new InvalidDataException();
                if(!String.IsNullOrEmpty(controller)&&(!m.ContainsKey("controller")||!Equal(controller,(string)m["controller"])))throw new InvalidDataException();
                lock(monitor) {
                    if(epoch<high)throw new InvalidDataException();
                    if(epoch>high) {
                        File.WriteAllText(Path.Combine(dir,"epoch"),epoch.ToString(),utf);
                        high=epoch;
                    }
                }
                if(automatic&&directory==baseUri&&m.ContainsKey("regions")){
                    var entries=m["regions"] as System.Collections.IEnumerable;
                    if(entries!=null){
                        var list=new List<string>();
                        foreach(object item in entries)list.Add(item as string);
                        ApplyRegions(list.ToArray(),true);
                    }
                }
                if((string)m["mode"]=="nat"&&(string)m["endpoint"]=="/session"){
                    var choice=new PathChoice(directory,"nat");
                    if(!String.IsNullOrEmpty(controller)&&m.ContainsKey("candidate"))
                        choice.Candidate=PublicCandidate(m["candidate"] as string);
                    return choice;
                }
                if((string)m["mode"]=="direct"&&!String.IsNullOrEmpty(directAddress)&&(string)m["endpoint"]==directAddress)return new PathChoice(directory,"direct");
                throw new InvalidDataException();
            }
        }
    }
    static async Task Pump(NetworkStream local,ClientWebSocket remote,bool send,CancellationToken token) {
        byte[] buf=new byte[32768];
        while(!token.IsCancellationRequested) {
            if(send) {
                int n=await local.ReadAsync(buf,0,buf.Length,token);
                if(n==0)return;
                await remote.SendAsync(new ArraySegment<byte>(buf,0,n),WebSocketMessageType.Binary,true,token);
            } else {
                var frame=await remote.ReceiveAsync(new ArraySegment<byte>(buf),token);
                if(frame.MessageType!=WebSocketMessageType.Binary)return;
                await local.WriteAsync(buf,0,frame.Count,token);
            }
        }
    }
    static void Record(string state) {
        lock(monitor)try{File.WriteAllText(Path.Combine(dir,"connection.txt"),DateTime.UtcNow.ToString("o")+" "+state,utf);}catch(IOException){}
    }
    static async Task Serve(TcpClient local) {
        using(local)try {
            var choices=Candidates();
            var stream=local.GetStream();
            bool tried=false;
            while(choices.Count>0) {
                var route=await FirstVerified(choices);
                bool mandatory=route.Mode=="direct";
                string target=mandatory||preferDirect ? directAddress : route.Candidate;
                if(mandatory||(!tried&&!String.IsNullOrEmpty(target)&&Now()>=Interlocked.Read(ref directRetry))){
                    tried=true;
                    TcpClient direct=null;
                    try{direct=await OpenDirect(target);}
                    catch(Exception){
                        Interlocked.Exchange(ref directRetry,Now()+60);
                        if(mandatory)throw;
                    }
                    if(direct!=null)using(direct){
                        Record("direct");
                        var other=direct.GetStream();
                        var at=Now();
                        await Task.WhenAny(stream.CopyToAsync(other),other.CopyToAsync(stream));
                        if(Now()-at<3)Interlocked.Exchange(ref directRetry,Now()+60);
                        return;
                    }
                }
                using(var ws=new ClientWebSocket())using(var cancel=new CancellationTokenSource()) {
                    ws.Options.KeepAliveInterval=TimeSpan.FromSeconds(15);
                    foreach(var h in Headers(route.Directory,"GET","/session",""))ws.Options.SetRequestHeader(h.Key,h.Value);
                    cancel.CancelAfter(choices.Count>0 ? 2500 : 9000);
                    try{await ws.ConnectAsync(new Uri("wss://"+route.Directory.Substring(8)+"/session"),cancel.Token);}
                    catch(Exception){lock(monitor)retryAt[route.Directory]=Now()+15;if(choices.Count==0)throw;continue;}
                    cancel.CancelAfter(Timeout.Infinite);
                    Record("nat");
                    var up=Pump(stream,ws,true,cancel.Token);
                    var down=Pump(stream,ws,false,cancel.Token);
                    await Task.WhenAny(up,down);
                    cancel.Cancel();ws.Abort();local.Close();
                    try{await Task.WhenAll(up,down);}catch(Exception){}
                    return;
                }
            }
        } catch(Exception e) {Record(e.GetType().Name);}
        finally {slots.Release();}
    }
    static async Task Listen() {
        var server=new TcpListener(IPAddress.Loopback,listen);
        server.ExclusiveAddressUse=true;
        server.Start(8);
        try {
            while(true) {
                var local=await server.AcceptTcpClientAsync();
                if(!slots.Wait(0)){local.Close();continue;}
                var worker=Serve(local);
                GC.KeepAlive(worker);
            }
        } finally {server.Stop();}
    }
    public static int Main(string[] args) {
        try {
            ServicePointManager.SecurityProtocol=SecurityProtocolType.Tls12;
            ServicePointManager.DefaultConnectionLimit=16;
            if(args.Length>=2 && args[0]=="--profile") {
                if(!System.Text.RegularExpressions.Regex.IsMatch(args[1],@"\A[a-f0-9]{16}\z"))return 2;
                dir=Path.Combine(Path.GetDirectoryName(dir),"Profiles",args[1],"Gateway");
                args=args.Length==3?new[]{args[2]}:new string[0];
            }
            var cfg=new JavaScriptSerializer().Deserialize<Dictionary<string,string>>(File.ReadAllText(Path.Combine(dir,"link.json")));
            id=cfg["id"];network=cfg["network"];baseUri=cfg["url"];directAddress=cfg["direct"];listen=int.Parse(cfg["listen"]);
            if(!baseUri.StartsWith("https://",StringComparison.Ordinal))return 2;
            if(!File.Exists(Path.Combine(dir,"..","enrolment.json"))){
                if(baseUri!="https://zentryc.com/zt-cloud/v1")return 2;
                pin=Hash(cfg["pin"]);
            } else {
                var enrol=new JavaScriptSerializer().Deserialize<Dictionary<string,object>>(File.ReadAllText(Path.Combine(dir,"..","enrolment.json")));
                pin=Hash((string)enrol["pin"]);
            }
            cfg.TryGetValue("controller",out controller);
            preferDirect=cfg.ContainsKey("preferDirect") && cfg["preferDirect"]=="1" && !String.IsNullOrEmpty(controller);
            var targets=new List<string>{baseUri};
            string regions;
            if(cfg.TryGetValue("regions",out regions)&&!String.IsNullOrEmpty(regions)){
                if(String.IsNullOrEmpty(controller))return 2;
                foreach(var region in regions.Split(',')){
                    if(!TrustedRegion(region)||targets.Count>=4||targets.Contains(region))return 2;
                    targets.Add(region);
                }
            }
            directories=targets.ToArray();
            // Existing enrolled profiles may use a versioned path on the same
            // fixed Zentryc origin. Only an authenticated reply there can add regions.
            automatic=targets.Count==1 && !String.IsNullOrEmpty(controller) &&
                (baseUri=="https://zentryc.com/zt-cloud/v1" ||
                 (cfg.ContainsKey("regional") && baseUri.StartsWith("https://zentryc.com/",StringComparison.Ordinal)));
            if(automatic){
                try{
                    if(File.Exists(CachePath()))ApplyRegions(new JavaScriptSerializer().Deserialize<string[]>(File.ReadAllText(CachePath())),false);
                    else if(cfg.ContainsKey("regional")&&!String.IsNullOrEmpty(cfg["regional"]))ApplyRegions(cfg["regional"].Split(','),false);
                }catch(Exception){directories=targets.ToArray();}
            }
            key=ProtectedData.Unprotect(File.ReadAllBytes(Path.Combine(dir,"link.bin")),null,DataProtectionScope.LocalMachine);
            high=File.Exists(Path.Combine(dir,"epoch"))?long.Parse(File.ReadAllText(Path.Combine(dir,"epoch"))):1;
            if(args.Length==1&&args[0]=="check"){Console.WriteLine("Verified "+FirstVerified(Candidates()).GetAwaiter().GetResult().Mode);return 0;}
            Listen().GetAwaiter().GetResult();return 0;
        }catch(Exception e){Console.WriteLine(e.GetType().Name);return 1;}
    }
}
