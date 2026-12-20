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

class AgentLink {
    static string dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),"ZenTrustConnect","Gateway");
    static readonly Encoding utf = new UTF8Encoding(false);
    static readonly SemaphoreSlim slots = new SemaphoreSlim(8,8);
    static byte[] key;
    static string id, network, pin, baseUri, directAddress;
    static int listen;
    static long high;
    static readonly object monitor = new object();
    static string Hex(byte[] v) { return BitConverter.ToString(v).Replace("-","").ToLowerInvariant(); }
    static string Hash(string s) { using(var sha=SHA256.Create()) return Hex(sha.ComputeHash(utf.GetBytes(s))); }
    static string Mac(string s) { using(var mac=new HMACSHA256(key))return Hex(mac.ComputeHash(utf.GetBytes(s))); }
    static long Now() { return (long)(DateTime.UtcNow - new DateTime(1970,1,1)).TotalSeconds; }
    static Dictionary<string,string> Headers(string method,string path,string body) {
        string nonce=Guid.NewGuid().ToString("N"), stamp=Now().ToString();
        string msg=String.Join("\n","ZT1",id,stamp,nonce,method,path,Hash(body));
        return new Dictionary<string,string>{{"X-ZT-ID",id},{"X-ZT-Time",stamp},{"X-ZT-Nonce",nonce},{"X-ZT-Proof",Mac(msg)}};
    }
    static bool Equal(string a,string b) {
        if(a==null || b==null || a.Length!=b.Length)return false;
        int diff=0;
        for(int i=0;i<a.Length;i++)diff|=a[i]^b[i];
        return diff==0;
    }
    static async Task<string> Resolve() {
        string body="{\"network\":\""+network+"\"}";
        var headers=Headers("POST","/resolve",body);
        var request=(HttpWebRequest)WebRequest.Create(baseUri+"/resolve");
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
                if(data.Length>4096||!Equal(Mac("ZT1-response\n"+headers["X-ZT-Nonce"]+"\n"+data),response.Headers["X-ZT-Reply"]))throw new InvalidDataException();
                var m=new JavaScriptSerializer().Deserialize<Dictionary<string,object>>(data);
                long expiry=Convert.ToInt64(m["expires"]), epoch=Convert.ToInt64(m["epoch"]);
                if((string)m["network"]!=network||(string)m["pin_digest"]!=pin||expiry<=Now()||expiry>Now()+210)throw new InvalidDataException();
                lock(monitor) {
                    if(epoch<high)throw new InvalidDataException();
                    if(epoch>high) {
                        File.WriteAllText(Path.Combine(dir,"epoch"),epoch.ToString(),utf);
                        high=epoch;
                    }
                }
                if((string)m["mode"]=="nat"&&(string)m["endpoint"]=="/session")return "nat";
                if((string)m["mode"]=="direct"&&!String.IsNullOrEmpty(directAddress)&&(string)m["endpoint"]==directAddress)return "direct";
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
            string mode=await Resolve();
            var stream=local.GetStream();
            if(mode=="direct") {
                var uri=new Uri(directAddress);
                if(uri.Scheme!="https"||uri.Port!=8443)throw new InvalidDataException();
                using(var tcp=new TcpClient()){
                    var attempt=tcp.ConnectAsync(uri.Host,uri.Port);
                    if(await Task.WhenAny(attempt,Task.Delay(8000))!=attempt)throw new TimeoutException();
                    await attempt;
                    Record("direct");
                    var other=tcp.GetStream();
                    await Task.WhenAny(stream.CopyToAsync(other),other.CopyToAsync(stream));
                }
            } else using(var ws=new ClientWebSocket())using(var cancel=new CancellationTokenSource()) {
                ws.Options.KeepAliveInterval=TimeSpan.FromSeconds(15);
                foreach(var h in Headers("GET","/session",""))ws.Options.SetRequestHeader(h.Key,h.Value);
                cancel.CancelAfter(9000);
                await ws.ConnectAsync(new Uri("wss://"+baseUri.Substring(8)+"/session"),cancel.Token);
                cancel.CancelAfter(Timeout.Infinite);
                Record("nat");
                var up=Pump(stream,ws,true,cancel.Token);
                var down=Pump(stream,ws,false,cancel.Token);
                await Task.WhenAny(up,down);
                cancel.Cancel();ws.Abort();local.Close();
                try{await Task.WhenAll(up,down);}catch(Exception){}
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
            key=ProtectedData.Unprotect(File.ReadAllBytes(Path.Combine(dir,"link.bin")),null,DataProtectionScope.LocalMachine);
            high=File.Exists(Path.Combine(dir,"epoch"))?long.Parse(File.ReadAllText(Path.Combine(dir,"epoch"))):1;
            if(args.Length==1&&args[0]=="check"){Console.WriteLine("Verified "+Resolve().GetAwaiter().GetResult());return 0;}
            Listen().GetAwaiter().GetResult();return 0;
        }catch(Exception e){Console.WriteLine(e.GetType().Name);return 1;}
    }
}
