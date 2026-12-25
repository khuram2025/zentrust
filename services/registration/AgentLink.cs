// Lab adapter for the existing Rust agent. Its TLS and map pins remain unchanged.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.NetworkInformation;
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

partial class AgentLink {
    static string dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),"ZenTrustConnect","Gateway");
    static readonly Encoding utf = new UTF8Encoding(false);
    static readonly SemaphoreSlim slots = new SemaphoreSlim(8,8);
    static byte[] key;
    static string id, network, pin, baseUri, directAddress;
    static int listen;
    static volatile string controller;
    static volatile string[] directories;
    static long directRetry;

    // Only the test program has a body for this, to put stand-ins on loopback
    // in the place of gateways. Without one the compiler leaves out the calls.
    static partial void Reach(ref string address);
    // The same for the limit of an attempt, once its connection is open.
    static partial void Reached(CancellationTokenSource limit);

    // Only an authenticated primary reply can update this cache. Regional
    // requests use a different, origin-bound station credential.
    static volatile bool automatic;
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
            if(save)try{Store(CachePath(),new JavaScriptSerializer().Serialize(urls));}
            catch(IOException){}catch(UnauthorizedAccessException){}
        }
    }
    static void Store(string file,string text){
        File.WriteAllText(file+".new",text,utf);
        if(File.Exists(file))File.Replace(file+".new",file,null);
        else File.Move(file+".new",file);
    }
    internal static bool TrustedRegion(string url){
        return url!=null && System.Text.RegularExpressions.Regex.IsMatch(url,
            @"\Ahttps://[a-z][a-z0-9-]{0,30}\.zentryc\.com/zt-cloud/v1\z");
    }

    internal sealed class PathChoice {
        public string Directory,Mode,Candidate;
        // It failed lately, and another one may still answer.
        public bool Late;
        public PathChoice(string address,string mode){Directory=address;Mode=mode;}
    }
    static bool preferDirect;
    // Milliseconds that do not jump when the clock of the machine is set.
    static readonly Stopwatch clock=Stopwatch.StartNew();
    static long Tick(){return clock.ElapsedMilliseconds+1;}

    sealed class Penalty {public long Until,Since;public int Failures;}
    static readonly Dictionary<string,Penalty> retryAt=new Dictionary<string,Penalty>();
    static long moved;
    // For a stream that chose the gateway at the given time: 15 seconds,
    // then twice as long for each failure in a row up to two minutes.
    static void Penalise(string endpoint,long chosen){
        lock(monitor){
            if(chosen<moved)return;
            Penalty p;
            if(!retryAt.TryGetValue(endpoint,out p))retryAt[endpoint]=p=new Penalty();
            // Streams that break together are one failure.
            if(chosen<p.Since)return;
            p.Since=Tick();
            p.Until=p.Since+Math.Min(15000L<<p.Failures,120000L);
            if(p.Failures<3)p.Failures++;
        }
    }
    static void AvoidDirect(long chosen){
        lock(monitor)if(chosen>=moved)Interlocked.Exchange(ref directRetry,Tick()+60000);
    }
    // On another network what failed before may work. What still fails on the
    // old one says nothing about the new one.
    static void NetworkChanged(){
        lock(monitor){
            moved=Tick();
            retryAt.Clear();
            Interlocked.Exchange(ref directRetry,0);
        }
    }
    static bool Penalised(string endpoint){
        Penalty p;
        lock(monitor)return retryAt.TryGetValue(endpoint,out p)&&p.Until>Tick();
    }
    static async Task<PathChoice> CheckedDirectory(string endpoint,bool wait,bool late){
        try {
            if(wait)await Task.Delay(900);
            var choice=await Resolve(endpoint);
            choice.Late=late;
            return choice;
        }
        catch(Exception){return null;}
    }
    // Race every usable route. A directory whose sessions failed lately still
    // answers here, and sooner than one far away that works. It is the last
    // resort: for when no other answered within this time.
    const int Patience=3000;
    internal static async Task<PathChoice> FirstVerified(List<Task<PathChoice>> waiting){
        var late=new List<PathChoice>();
        Task limit=null;
        while(waiting.Count>0){
            var next=new List<Task>(waiting);
            if(limit!=null)next.Add(limit);
            var first=await Task.WhenAny(next);
            if(first==limit)break;
            var task=(Task<PathChoice>)first;
            waiting.Remove(task);
            var result=await task;
            if(result==null)continue;
            if(result.Late){
                late.Add(result);
                if(limit==null)limit=Task.Delay(Patience);
                continue;
            }
            // Still there if this one fails.
            foreach(var other in late)waiting.Add(Task.FromResult(other));
            return result;
        }
        if(late.Count>0){
            for(int i=1;i<late.Count;i++)waiting.Add(Task.FromResult(late[i]));
            return late[0];
        }
        throw new IOException("No verified directory is reachable");
    }
    static List<Task<PathChoice>> Candidates(){
        var candidates=new List<Task<PathChoice>>();
        var targets=directories;
        bool all=Array.TrueForAll(targets,Penalised);
        foreach(var endpoint in targets){
            bool wait=Penalised(endpoint);
            candidates.Add(CheckedDirectory(endpoint,wait,wait&&!all));
        }
        return candidates;
    }
    // Never send any agent bytes until a path is selected. After that the
    // pinned Rust TLS client must re-dial on failure, without replay.
    internal static async Task<TcpClient> OpenDirect(string address){
        Uri uri;
        if(!Uri.TryCreate(address,UriKind.Absolute,out uri)||uri.Scheme!="https"||uri.Port!=8443||
            uri.AbsolutePath!="/"||uri.UserInfo!=""||uri.Query!=""||uri.Fragment!="")throw new InvalidDataException();
        Reach(ref address);
        uri=new Uri(address);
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
        string address=directory+"/resolve";
        Reach(ref address);
        var request=(HttpWebRequest)WebRequest.Create(address);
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
                if(enrolled&&directory==baseUri&&String.IsNullOrEmpty(controller))Migrate(m);
                if(automatic&&directory==baseUri){
                    var regions=Regions(m);
                    if(regions!=null)ApplyRegions(regions,true);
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
    static string[] Regions(Dictionary<string,object> reply){
        object value;
        var entries=reply.TryGetValue("regions",out value)?value as System.Collections.IEnumerable:null;
        if(entries==null)return null;
        var list=new List<string>();
        foreach(object item in entries)list.Add(item as string);
        return list.ToArray();
    }
    // Older profiles do not hold the ID of their controller and so cannot use
    // regional gateways. They learn it once, from a reply of their own
    // directory that passed every check, also that of the pin this device
    // enrolled with. If anything here fails the profile stays as it is.
    static bool enrolled;
    static void Migrate(Dictionary<string,object> reply){
        if(!baseUri.StartsWith("https://zentryc.com/",StringComparison.Ordinal))return;
        lock(monitor)try{
            object value;
            var found=reply.TryGetValue("controller",out value)?value as string:null;
            if(found==null||!System.Text.RegularExpressions.Regex.IsMatch(found,@"\A[a-f0-9]{32}\z")||
                !String.IsNullOrEmpty(controller))return;
            ValidateRegions(Regions(reply)??new string[0]);
            string file=Path.Combine(dir,"link.json"),backup=file+".pre065";
            var before=File.ReadAllBytes(file);
            var json=new JavaScriptSerializer();
            var cfg=json.Deserialize<Dictionary<string,object>>(File.ReadAllText(file));
            if((string)cfg["id"]!=id||(string)cfg["network"]!=network||(string)cfg["url"]!=baseUri)return;
            var known=cfg.TryGetValue("controller",out value)?value as string:null;
            if(String.IsNullOrEmpty(known)){
                cfg["controller"]=found;
                if(!cfg.ContainsKey("regional"))cfg["regional"]="";
                var after=utf.GetBytes(json.Serialize(cfg));
                using(var next=new FileStream(file+".new",FileMode.Create,FileAccess.Write)){
                    next.Write(after,0,after.Length);
                    next.Flush(true);
                }
                try{File.Replace(file+".new",file,File.Exists(backup)?null:backup);}
                catch(Exception){
                    // Windows can fail between its two renames.
                    if(!File.Exists(file))File.WriteAllBytes(file,before);
                    File.Delete(file+".new");
                    throw;
                }
            }else if(known!=found)return;
            controller=found;
            automatic=directories.Length==1;
        }catch(Exception){}
    }

    // One local connection and what carries it.
    sealed class Flow {
        public readonly string Port,Directory,Carrier;
        public readonly long Began=Tick();
        public readonly TaskCompletionSource<bool> Asked=new TaskCompletionSource<bool>();
        public volatile bool Answered,LocalEnded,Broken;
        // When the last bytes came back, and the first ones sent since then.
        public long Answer,Question;
        public Flow(string port,string directory,string carrier){Port=port;Directory=directory;Carrier=carrier;}
    }
    // Unanswered bytes are overdue after this time. A connection of zt-node
    // through a gateway is never silent as long as the second one: it asks
    // every six seconds or more often.
    const int Overdue=5000,Silent=10000,DirectOverdue=3000;

    static async Task Up(NetworkStream local,Func<byte[],int,Task> send,Flow flow) {
        byte[] buf=new byte[32768];
        while(true) {
            int n=0;
            try{n=await local.ReadAsync(buf,0,buf.Length);}
            finally{if(n==0)flow.LocalEnded=true;}
            if(n==0)return;
            if(flow.Question==0)flow.Question=Tick();
            flow.Asked.TrySetResult(true);
            await send(buf,n);
        }
    }
    static async Task Down(NetworkStream local,Func<byte[],Task<int>> receive,Flow flow) {
        byte[] buf=new byte[32768];
        int n;
        while((n=await receive(buf))>=0) {
            if(n==0)continue;
            flow.Answer=Tick();flow.Question=0;
            if(!flow.Answered){
                flow.Answered=true;
                if(flow.Directory!=null)lock(monitor)retryAt.Remove(flow.Directory);
            }
            await local.WriteAsync(buf,0,n);
        }
    }
    static async Task Unanswered(Flow flow,int limit,CancellationToken token) {
        await flow.Asked.Task;
        await Task.Delay(limit,token);
        if(flow.Answered)await Task.Delay(Timeout.Infinite,token);
    }
    // Moves bytes until one side ends or the first answer is overdue. Bytes
    // that were read here went to this carrier and are never sent again.
    // Broken means that the far side is to blame. It is known before the
    // sockets close, because zt-node dials again at once.
    static async Task Carry(Flow flow,string state,NetworkStream local,Func<byte[],int,Task> send,
            Func<byte[],Task<int>> receive,int limit,Action close) {
        try {
            Opened(flow,state);
            using(var stop=new CancellationTokenSource()) {
                var up=Up(local,send,flow);
                var down=Down(local,receive,flow);
                await Task.WhenAny(up,down,Unanswered(flow,limit,stop.Token));
                long now=Tick(),asked=flow.Question;
                flow.Broken=flow.Answered ? asked!=0&&now-asked>Overdue&&now-flow.Answer>Silent
                    : flow.Asked.Task.IsCompleted&&!flow.LocalEnded;
                stop.Cancel();close();
                // Both directions end with their sockets. One that does not
                // must not keep the slot.
                await Task.WhenAny(Task.WhenAll(up,down),Task.Delay(2000));
            }
        } finally {Closed(flow);}
    }

    // streams.json tells zt-node what carries each of its connections. They
    // are told apart by the port it connected from.
    static readonly Dictionary<string,Flow> open=new Dictionary<string,Flow>();
    static readonly object files=new object();
    static string published;
    static void Opened(Flow flow,string state) {
        lock(monitor){open[flow.Port]=flow;Record(state);}
        Publish(20);
    }
    static void Closed(Flow flow) {
        lock(monitor){
            // Windows may have given the port to the next connection.
            Flow now;
            if(!open.TryGetValue(flow.Port,out now)||now!=flow)return;
            open.Remove(flow.Port);
        }
        Publish(20);
    }
    // Never disturbs a stream. A reader can hold the file for a moment, then
    // it is written a little later.
    static void Publish(int tries) {
        lock(files)try{
            var all=new Dictionary<string,string>();
            lock(monitor)foreach(var item in open)all[item.Key]=item.Value.Carrier;
            string text=new JavaScriptSerializer().Serialize(all);
            if(text==published)return;
            published=null;
            Store(Path.Combine(dir,"streams.json"),text);
            published=text;
            return;
        }catch(Exception){}
        if(tries>0){
            var later=PublishLater(tries-1);
            GC.KeepAlive(later);
        }
    }
    static async Task PublishLater(int tries) {
        await Task.Delay(250);
        Publish(tries);
    }
    static void Record(string state) {
        lock(monitor)try{File.WriteAllText(Path.Combine(dir,"connection.txt"),DateTime.UtcNow.ToString("o")+" "+state,utf);}
        catch(IOException){}catch(UnauthorizedAccessException){}
    }
    // A stream that is still open says more than one that failed.
    static void Failed(Exception e) {
        lock(monitor)if(open.Count==0)Record(e.GetType().Name);
    }
    static async Task Serve(TcpClient local) {
        using(local)try {
            var choices=Candidates();
            var stream=local.GetStream();
            string port=((IPEndPoint)local.Client.RemoteEndPoint).Port.ToString();
            bool tried=false;
            while(choices.Count>0) {
                var route=await FirstVerified(choices);
                bool mandatory=route.Mode=="direct";
                string target=mandatory||preferDirect ? directAddress : route.Candidate;
                if(mandatory||(!tried&&!String.IsNullOrEmpty(target)&&Tick()>=Interlocked.Read(ref directRetry))){
                    tried=true;
                    long at=Tick();
                    TcpClient direct=null;
                    try{direct=await OpenDirect(target);}
                    catch(Exception){
                        AvoidDirect(at);
                        if(mandatory)throw;
                    }
                    if(direct!=null)using(direct){
                        var other=direct.GetStream();
                        var flow=new Flow(port,null,"direct/"+((IPEndPoint)direct.Client.RemoteEndPoint).Address);
                        await Carry(flow,"direct",stream,(data,n)=>other.WriteAsync(data,0,n),
                            async data=>{
                                int n=await other.ReadAsync(data,0,data.Length);
                                return n==0 ? -1 : n;
                            },mandatory ? Timeout.Infinite : DirectOverdue,()=>{
                                if((flow.Broken&&!flow.Answered)||Tick()-flow.Began<3000)AvoidDirect(flow.Began);
                                direct.Close();local.Close();
                            });
                        if(flow.Broken&&!flow.Answered)throw new IOException("No answer on the direct path");
                        return;
                    }
                }
                // The limit for the attempt has a source of its own. On a busy
                // computer it can fire late, and must not end a stream that
                // is open by then.
                using(var ws=new ClientWebSocket())using(var attempt=new CancellationTokenSource())
                using(var cancel=new CancellationTokenSource()) {
                    long at=Tick();
                    ws.Options.KeepAliveInterval=TimeSpan.FromSeconds(15);
                    foreach(var h in Headers(route.Directory,"GET","/session",""))ws.Options.SetRequestHeader(h.Key,h.Value);
                    attempt.CancelAfter(choices.Count>0 ? 2500 : 9000);
                    string address="wss://"+route.Directory.Substring(8)+"/session";
                    Reach(ref address);
                    try{await ws.ConnectAsync(new Uri(address),attempt.Token);}
                    catch(Exception){Penalise(route.Directory,at);if(choices.Count==0)throw;continue;}
                    Reached(attempt);
                    var flow=new Flow(port,route.Directory,new Uri(route.Directory).Host);
                    await Carry(flow,"nat",stream,
                        (data,n)=>ws.SendAsync(new ArraySegment<byte>(data,0,n),WebSocketMessageType.Binary,true,cancel.Token),
                        async data=>{
                            var frame=await ws.ReceiveAsync(new ArraySegment<byte>(data),cancel.Token);
                            return frame.MessageType==WebSocketMessageType.Binary ? frame.Count : -1;
                        },Overdue,()=>{
                            // The gateway took the bytes but has no working
                            // link to the controller. The next stream goes
                            // elsewhere. These bytes are not sent there.
                            // Its last answer, not its start, says that it
                            // worked on this network.
                            if(flow.Broken)Penalise(route.Directory,flow.Answered?flow.Answer:at);
                            cancel.Cancel();ws.Abort();local.Close();
                        });
                    if(flow.Broken&&!flow.Answered)throw new IOException("No answer from the controller");
                    return;
                }
            }
        } catch(Exception e) {Failed(e);}
        finally {slots.Release();}
    }
    static async Task Listen() {
        var server=new TcpListener(IPAddress.Loopback,listen);
        server.ExclusiveAddressUse=true;
        server.Start(8);
        // A killed process left the streams of its time behind.
        Publish(20);
        try{NetworkChange.NetworkAddressChanged+=(sender,e)=>NetworkChanged();}
        catch(NetworkInformationException){}
        try {
            while(true) {
                TcpClient local=null;
                try{local=await server.AcceptTcpClientAsync();}
                catch(SocketException e){
                    // One caller that already left does not end the others.
                    if(e.SocketErrorCode!=SocketError.ConnectionReset)throw;
                }
                if(local==null)continue;
                if(!slots.Wait(0)){local.Close();continue;}
                var worker=Serve(local);
                GC.KeepAlive(worker);
            }
        } finally {server.Stop();}
    }
    static bool Load() {
        string file=Path.Combine(dir,"link.json");
        // The process was ended in the middle of a migration.
        if(!File.Exists(file)&&File.Exists(file+".pre065"))File.Copy(file+".pre065",file);
        var cfg=new JavaScriptSerializer().Deserialize<Dictionary<string,string>>(File.ReadAllText(file));
        id=cfg["id"];network=cfg["network"];baseUri=cfg["url"];directAddress=cfg["direct"];listen=int.Parse(cfg["listen"]);
        if(!baseUri.StartsWith("https://",StringComparison.Ordinal))return false;
        if(!File.Exists(Path.Combine(dir,"..","enrolment.json"))){
            if(baseUri!="https://zentryc.com/zt-cloud/v1")return false;
            pin=Hash(cfg["pin"]);
        } else {
            var enrol=new JavaScriptSerializer().Deserialize<Dictionary<string,object>>(File.ReadAllText(Path.Combine(dir,"..","enrolment.json")));
            pin=Hash((string)enrol["pin"]);
            enrolled=true;
        }
        string known;
        cfg.TryGetValue("controller",out known);
        controller=known;
        preferDirect=cfg.ContainsKey("preferDirect") && cfg["preferDirect"]=="1" && !String.IsNullOrEmpty(controller);
        var targets=new List<string>{baseUri};
        string regions;
        if(cfg.TryGetValue("regions",out regions)&&!String.IsNullOrEmpty(regions)){
            if(String.IsNullOrEmpty(controller))return false;
            foreach(var region in regions.Split(',')){
                if(!TrustedRegion(region)||targets.Count>=4||targets.Contains(region))return false;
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
        return true;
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
            if(!Load())return 2;
            key=ProtectedData.Unprotect(File.ReadAllBytes(Path.Combine(dir,"link.bin")),null,DataProtectionScope.LocalMachine);
            high=File.Exists(Path.Combine(dir,"epoch"))?long.Parse(File.ReadAllText(Path.Combine(dir,"epoch"))):1;
            if(args.Length==1&&args[0]=="check"){Console.WriteLine("Verified "+FirstVerified(Candidates()).GetAwaiter().GetResult().Mode);return 0;}
            Listen().GetAwaiter().GetResult();return 0;
        }catch(Exception e){Console.WriteLine(e.GetType().Name);return 1;}
    }
}
