// Runs the real bridge against stand-ins for the gateways and the controller
// on loopback. Test-Bridge.ps1 compiles and starts it.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Web.Script.Serialization;

static class BridgeTest {
    static int Main(string[] args){
        var limit=new Timer(state=>{Console.WriteLine("FAILED: the tests did not end");Environment.Exit(3);},null,110000,Timeout.Infinite);
        try{return AgentLink.Test(args[0]);}
        finally{limit.Dispose();}
    }
}

// The device side of one connection, in the place of zt-node.
sealed class Caller : IDisposable {
    readonly TcpClient tcp=new TcpClient();
    readonly NetworkStream stream;
    readonly Stopwatch age=Stopwatch.StartNew();
    public readonly string Port;
    public Caller(int listen){
        tcp.Connect(IPAddress.Loopback,listen);
        stream=tcp.GetStream();
        Port=((IPEndPoint)tcp.Client.LocalEndPoint).Port.ToString();
    }
    public long Age {get{return age.ElapsedMilliseconds;}}
    public void Send(byte[] data){stream.Write(data,0,data.Length);}
    // Null when the bridge closed the connection first.
    public byte[] Read(int count,int wait){
        var data=new byte[count];
        stream.ReadTimeout=wait;
        try{
            for(int at=0;at<count;){
                int n=stream.Read(data,at,count-at);
                if(n==0)return null;
                at+=n;
            }
        }catch(IOException e){
            var why=e.InnerException as SocketException;
            if(why!=null&&why.SocketErrorCode==SocketError.TimedOut)throw new TimeoutException("Nothing came back");
            return null;
        }
        return data;
    }
    public bool Echo(byte[] data){
        Send(data);
        var back=Read(data.Length,8000);
        return back!=null&&back.SequenceEqual(data);
    }
    public void Abort(){tcp.LingerState=new LingerOption(true,0);tcp.Close();}
    public void Dispose(){tcp.Close();}
}

abstract class StandIn {
    readonly TcpListener server=new TcpListener(IPAddress.Loopback,0);
    readonly List<MemoryStream> got=new List<MemoryStream>();
    // answer, silent, drop (ends after the first bytes) or refuse
    public volatile string Mode="answer";
    protected StandIn(string host){
        server.Start();
        AgentLink.Place(host,((IPEndPoint)server.LocalEndpoint).Port);
        var accept=new Thread(()=>{
            while(true){
                var client=server.AcceptTcpClient();
                var work=new Thread(()=>{
                    using(client)try{Serve(client.GetStream());}
                    catch(IOException){}catch(ObjectDisposedException){}
                });
                work.IsBackground=true;work.Start();
            }
        });
        accept.IsBackground=true;accept.Start();
    }
    protected abstract void Serve(NetworkStream stream);
    protected MemoryStream Session(){
        var all=new MemoryStream();
        lock(got)got.Add(all);
        return all;
    }
    // What arrived on each stream since the last call.
    public List<byte[]> Taken(){
        lock(got){
            var all=got.Select(s=>{lock(s)return s.ToArray();}).ToList();
            got.Clear();
            return all;
        }
    }
    protected static byte[] Exactly(Stream stream,int count){
        var data=new byte[count];
        for(int at=0;at<count;){
            int n=stream.Read(data,at,count-at);
            if(n==0)throw new IOException();
            at+=n;
        }
        return data;
    }
}

// A raw TLS port as the controller has it. The bridge does not look inside.
sealed class Controller : StandIn {
    public Controller(string host):base(host){}
    protected override void Serve(NetworkStream stream){
        var all=Session();
        var buf=new byte[65536];
        int n;
        while((n=stream.Read(buf,0,buf.Length))!=0){
            lock(all)all.Write(buf,0,n);
            if(Mode=="answer")stream.Write(buf,0,n);
        }
    }
}

// The parts of services/registration/cloud.py that a device uses.
sealed class Gateway : StandIn {
    public readonly string Host,Url;
    public volatile int Delay;
    public volatile bool Down,Forge,Derived;
    public volatile string Error;
    public Action<Dictionary<string,object>> Change;
    public Gateway(string host,string path="/zt-cloud/v1"):base(host){Host=host;Url="https://"+host+path;}

    static string Hex(byte[] data){return BitConverter.ToString(data).Replace("-","").ToLowerInvariant();}
    string Mac(string text){
        var key=AgentLink.StationKey;
        // A regional gateway only ever holds a key made for its own address.
        if(Derived)using(var derive=new HMACSHA256(key))key=derive.ComputeHash(Encoding.UTF8.GetBytes("ZT-REGION-1\n"+Url));
        using(var mac=new HMACSHA256(key))return Hex(mac.ComputeHash(Encoding.UTF8.GetBytes(text)));
    }
    static void Text(NetworkStream stream,string text){
        var data=Encoding.UTF8.GetBytes(text);
        stream.Write(data,0,data.Length);
    }
    protected override void Serve(NetworkStream stream){
        var head=new List<byte>();
        while(head.Count<4||head[head.Count-1]!=10||head[head.Count-3]!=10)head.Add(Exactly(stream,1)[0]);
        var lines=Encoding.ASCII.GetString(head.ToArray()).Split(new[]{"\r\n"},StringSplitOptions.RemoveEmptyEntries);
        var first=lines[0].Split(' ');
        var fields=new Dictionary<string,string>(StringComparer.OrdinalIgnoreCase);
        foreach(var line in lines.Skip(1))fields[line.Substring(0,line.IndexOf(':'))]=line.Substring(line.IndexOf(':')+1).Trim();
        string path=first[1].Substring(first[1].LastIndexOf('/'));
        byte[] body=new byte[0];
        if(first[0]=="POST"){
            if(fields.ContainsKey("Expect"))Text(stream,"HTTP/1.1 100 Continue\r\n\r\n");
            body=Exactly(stream,int.Parse(fields["Content-Length"]));
        }
        string digest;
        using(var sha=SHA256.Create())digest=Hex(sha.ComputeHash(body));
        if(fields["X-ZT-Proof"]!=Mac(String.Join("\n","ZT1",fields["X-ZT-ID"],fields["X-ZT-Time"],fields["X-ZT-Nonce"],first[0],path,digest))){
            Error="wrong proof at "+Host+path;
            Text(stream,"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        }else if(path=="/resolve")Resolve(stream,fields["X-ZT-Nonce"]);
        else if(path=="/session"&&Mode!="refuse")Session(stream,fields["Sec-WebSocket-Key"]);
        else Text(stream,"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    }
    void Resolve(NetworkStream stream,string nonce){
        Thread.Sleep(Delay);
        if(Down){Text(stream,"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");return;}
        var reply=AgentLink.Reply();
        if(Change!=null)Change(reply);
        string text=new JavaScriptSerializer().Serialize(reply),mac=Mac("ZT1-response\n"+nonce+"\n"+text);
        if(Forge)mac=new string('0',64);
        Text(stream,"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-ZT-Reply: "+mac+
            "\r\nContent-Length: "+Encoding.UTF8.GetByteCount(text)+"\r\nConnection: close\r\n\r\n"+text);
    }
    void Session(NetworkStream stream,string key){
        using(var sha=SHA1.Create())
            Text(stream,"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: "+
                Convert.ToBase64String(sha.ComputeHash(Encoding.ASCII.GetBytes(key+"258EAFA5-E914-47DA-95CA-C5AB0DC85B11")))+"\r\n\r\n");
        var all=Session();
        while(true){
            var start=Exactly(stream,2);
            int size=start[1]&127;
            if(size==126){var n=Exactly(stream,2);size=n[0]<<8|n[1];}
            else if(size==127)throw new IOException();
            var mask=Exactly(stream,4);
            var data=Exactly(stream,size);
            for(int i=0;i<size;i++)data[i]^=mask[i&3];
            if((start[0]&15)==8)return;
            if((start[0]&15)!=2)continue;
            bool opening;
            lock(all){opening=all.Length==0;all.Write(data,0,size);}
            // As cloud.py does it: a stream begins with a TLS hello.
            if(opening&&(size<2||data[0]!=0x16||data[1]!=3)){Error="no TLS hello at "+Host;return;}
            if(Mode=="drop")return;
            if(Mode!="answer")continue;
            var frame=size<126 ? new byte[]{0x82,(byte)size} : new byte[]{0x82,126,(byte)(size>>8),(byte)size};
            stream.Write(frame.Concat(data).ToArray(),0,frame.Length+size);
        }
    }
}

partial class AgentLink {
    // Every address leads to a stand-in here. One without a stand-in is a
    // mistake in the test and must not leave the machine.
    static readonly Dictionary<string,int> places=new Dictionary<string,int>();
    internal static void Place(string host,int port){lock(places)places[host]=port;}
    static partial void Reach(ref string address){
        var uri=new Uri(address);
        lock(places)address=(uri.Scheme=="wss" ? "ws" : "http")+"://127.0.0.1:"+places[uri.Host]+uri.AbsolutePath;
    }
    // A limit that fires late, as on a busy computer.
    static volatile bool late;
    static partial void Reached(CancellationTokenSource limit){if(late)limit.Cancel();}
    internal static byte[] StationKey {get{return key;}}
    internal static Dictionary<string,object> Reply(){
        return new Dictionary<string,object>{{"network",Network},{"controller",Tenant},{"mode","nat"},{"endpoint","/session"},
            {"epoch",1},{"expires",Now()+100},{"pin_digest",Hash(Pin)},{"regions",new[]{west.Url}},{"candidate",""}};
    }

    const string Network="00112233445566aa",Tenant="0123456789abcdef0123456789abcdef",Station="fedcba9876543210fedcba9876543210";
    const string Pin="sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    static Gateway home,west;
    static int serial;

    static void Need(bool ok,string what){if(!ok)throw new Exception(what);}
    static void Until(Func<bool> done,int wait,string what){
        var time=Stopwatch.StartNew();
        while(!done()){
            Need(time.ElapsedMilliseconds<wait,what);
            Thread.Sleep(20);
        }
    }
    // Looks like the start of TLS and is different every time.
    static byte[] Hello(int size=200){
        var data=new byte[size];
        new Random(++serial).NextBytes(data);
        data[0]=0x16;data[1]=3;data[2]=1;
        return data;
    }
    static string Shared(string name){
        using(var file=new FileStream(Path.Combine(dir,name),FileMode.Open,FileAccess.Read,FileShare.ReadWrite|FileShare.Delete))
        using(var reader=new StreamReader(file))return reader.ReadToEnd();
    }
    static Dictionary<string,string> Streams(){
        for(int i=0;;i++)
            // Windows takes the old name away a moment before the new file has it.
            try{return new JavaScriptSerializer().Deserialize<Dictionary<string,string>>(Shared("streams.json"));}
            catch(IOException){if(i>50)throw;Thread.Sleep(2);}
            catch(UnauthorizedAccessException){if(i>50)throw;Thread.Sleep(2);}
    }
    static string Carrier(Caller caller){
        string name;
        return Streams().TryGetValue(caller.Port,out name)?name:"";
    }
    // Empty while it is being written.
    static string State(){return Shared("connection.txt").Split(' ').Last();}
    static Penalty Held(Gateway g){lock(monitor){Penalty p;return retryAt.TryGetValue(g.Url,out p)?p:null;}}
    static Caller Dial(){return new Caller(listen);}
    static void Idle(){
        Until(()=>slots.CurrentCount==8,4000,"A slot was not released");
        Until(()=>Streams().Count==0,2000,"An ended stream is still named");
        lock(monitor)Need(open.Count==0,"An ended stream is still open");
    }
    static void Fresh(){
        lock(monitor){retryAt.Remove(home.Url);retryAt.Remove(west.Url);directRetry=0;}
        id=Station;network=Network;baseUri=home.Url;directAddress="";pin=Hash(Pin);high=1;
        controller=Tenant;automatic=true;directories=new[]{home.Url,west.Url};
        foreach(var g in new[]{home,west}){
            g.Mode="answer";g.Delay=0;g.Down=g.Forge=false;g.Change=null;g.Taken();
            g.Derived=g==west;
        }
        west.Delay=200;
    }

    // --- streams.json, slots ---

    static void NamesEveryStream(){
        using(var a=Dial()){
            Need(a.Echo(Hello()),"No answer through the first gateway");
            home.Delay=400;west.Delay=0;
            using(var b=Dial()){
                Need(b.Echo(Hello()),"No answer through the second gateway");
                var all=Streams();
                Need(all.Count==2&&all[a.Port]=="zentryc.com"&&all[b.Port]=="gw-west.zentryc.com","Wrong names");
                Until(()=>State()=="nat",1000,"Wrong state");
                Need(slots.CurrentCount==6,"Wrong number of slots");
            }
            Until(()=>Streams().Count==1,2000,"The ended stream is still named");
            Need(Carrier(a)=="zentryc.com"&&a.Echo(Hello()),"The other stream suffered");
        }
        Idle();
        Need(Shared("streams.json")=="{}","The file is not empty");
        // The port of an ended stream can be in use again before the bridge
        // is done with that one.
        Flow old=new Flow("1",home.Url,"old"),next=new Flow("1",home.Url,"new");
        Opened(old,"nat");Opened(next,"nat");Closed(old);Closed(old);
        Need(Streams()["1"]=="new","The next stream lost its name");
        Closed(next);
        Idle();
    }
    // As zt-node does it: on threads of its own. The bridge needs the shared
    // ones, and a computer with few cores has few of them.
    static void Each(int count,Action<int> work){
        Exception bad=null;
        var threads=Enumerable.Range(0,count).Select(i=>new Thread(()=>{try{work(i);}catch(Exception e){bad=e;}})).ToList();
        foreach(var t in threads)t.Start();
        foreach(var t in threads)t.Join();
        if(bad!=null)throw bad;
    }
    static void OutlivesLateLimit(){
        late=true;
        try{
            using(var a=Dial()){
                Need(a.Echo(Hello()),"The limit of the attempt ended an open stream");
                Need(a.Echo(Hello(100000))&&Carrier(a)=="zentryc.com","The stream did not last");
            }
            Idle();
            Need(Held(home)==null,"The gateway was blamed");
        }finally{late=false;}
    }
    static void ManyAtOnce(){
        var sent=new List<byte[]>();
        var all=new List<Caller>();
        bool stop=false;
        // Another program that opens the file as File.ReadAllText does and
        // so keeps it from being replaced while it reads.
        string bad=null;
        var reader=new Thread(()=>{
            while(!Volatile.Read(ref stop)){
                try{new JavaScriptSerializer().Deserialize<Dictionary<string,string>>(File.ReadAllText(Path.Combine(dir,"streams.json"))).ToString();}
                catch(IOException){}catch(UnauthorizedAccessException){}
                catch(Exception e){bad=e.GetType().Name;}
            }
        });
        reader.Start();
        try{
            for(int i=0;i<8;i++){all.Add(Dial());sent.Add(Hello(100000));}
            Each(8,i=>Need(all[i].Echo(sent[i]),"Bytes were lost"));
            Need(slots.CurrentCount==0,"Slots");
            using(var more=Dial())Need(more.Read(1,3000)==null,"A ninth stream was accepted");
            Until(()=>all.All(c=>Carrier(c)=="zentryc.com"),3000,"Not every stream is named");
        }finally{
            foreach(var c in all)c.Dispose();
            Volatile.Write(ref stop,true);reader.Join();
        }
        Need(bad==null,"A half written file was read: "+bad);
        Idle();
        var got=home.Taken();
        Need(got.Count==8&&sent.All(s=>got.Count(g=>g.SequenceEqual(s))==1)&&west.Taken().Count==0,"Bytes were changed or repeated");
    }
    static void WorksWithoutTheFile(){
        // Not while the streams of a test before this one are still ending.
        Idle();
        Caller a;
        using(new FileStream(Path.Combine(dir,"streams.json"),FileMode.Open,FileAccess.Read,FileShare.None)){
            a=Dial();
            Need(a.Echo(Hello()),"The stream needs the file");
        }
        using(a){
            Until(()=>Carrier(a)=="zentryc.com",2000,"The name was not written later");
            Need(a.Echo(Hello()),"The stream broke");
        }
        Idle();
    }
    static void SurvivesAbortedCallers(){
        for(int i=0;i<150;i++){
            var c=Dial();
            if(i%2==0)c.Send(Hello());
            c.Abort();
        }
        Until(()=>slots.CurrentCount==8,12000,"A slot was not released");
        Fresh();
        using(var a=Dial())Need(a.Echo(Hello()),"The bridge does not answer any more");
        Idle();
    }

    // --- gateways without a working controller link ---

    static void LeavesDeadLink(){
        home.Mode="silent";
        byte[] first=Hello(),second=Hello();
        using(var a=Dial()){
            a.Send(first);
            Until(()=>Carrier(a)=="zentryc.com",2000,"Not on the expected gateway");
            Need(a.Read(1,9000)==null,"An answer from nowhere");
            Need(Held(home)!=null&&Held(west)==null,"Wrong penalty");
            Need(a.Age>4800&&a.Age<6500,"Left after "+a.Age+" ms");
        }
        Until(()=>State()=="IOException",1000,"The failure is not recorded");
        using(var b=Dial()){
            Need(b.Echo(second)&&b.Age<1500,"The other gateway was not used at once");
            Need(Carrier(b)=="gw-west.zentryc.com","Wrong name");
            Until(()=>State()=="nat",1000,"Wrong state");
        }
        Idle();
        var h=home.Taken();var w=west.Taken();
        Need(h.Count==1&&h[0].SequenceEqual(first),"The dead gateway did not get the bytes once");
        Need(w.Count==1&&w[0].SequenceEqual(second),"Bytes were sent again elsewhere");
    }
    static void LeavesClosingGateway(){
        home.Mode="drop";
        byte[] first=Hello();
        using(var a=Dial()){
            a.Send(first);
            Need(a.Read(1,3000)==null&&a.Age<2000,"Not closed at once");
            Need(Held(home)!=null,"No penalty");
        }
        using(var b=Dial())Need(b.Echo(Hello())&&Carrier(b)=="gw-west.zentryc.com","The other gateway was not used");
        Need(home.Taken().Single().SequenceEqual(first)&&west.Taken().Count==1,"Bytes were sent again");
    }
    static void MovesOnBeforeAnyByte(){
        home.Mode="refuse";
        byte[] first=Hello();
        using(var a=Dial()){
            Need(a.Echo(first)&&Carrier(a)=="gw-west.zentryc.com","No other gateway after a refusal");
            Need(Held(home)!=null&&home.Taken().Count==0&&west.Taken().Single().SequenceEqual(first),"Wrong traffic");
        }
    }
    static void TriesPenalisedOnes(){
        Penalise(home.Url,Tick());Penalise(west.Url,Tick());
        using(var a=Dial()){
            Need(a.Echo(Hello()),"No gateway was tried");
            Need(a.Age>=850&&a.Age<3000,"Tried after "+a.Age+" ms");
            Need(Carrier(a)=="zentryc.com"&&Held(home)==null&&Held(west)!=null,"A working stream did not clear the penalty");
        }
    }
    // The other gateway is far away: slow, but it works.
    static void WaitsForSlowGateway(){
        home.Mode="silent";west.Delay=1500;
        Penalise(home.Url,Tick());
        for(int i=0;i<2;i++)using(var a=Dial())
            Need(a.Echo(Hello())&&Carrier(a)=="gw-west.zentryc.com"&&a.Age<3000,"The gateway without a link was used again");
        Need(home.Taken().Count==0,"Bytes went to the gateway without a link");
        // Not for ever, and not when there is nothing to wait for.
        home.Mode="answer";west.Delay=6000;
        using(var a=Dial())Need(a.Echo(Hello())&&Carrier(a)=="zentryc.com"&&a.Age>3500&&a.Age<5500,"Not the last resort after "+a.Age+" ms");
        Penalise(home.Url,Tick());west.Delay=0;west.Down=true;
        using(var a=Dial())Need(a.Echo(Hello())&&Carrier(a)=="zentryc.com"&&a.Age<2500,"Waited for nobody: "+a.Age+" ms");
    }
    static void DoesNotBlameGateway(){
        home.Mode="silent";
        using(var a=Dial()){
            a.Send(Hello());
            Until(()=>Carrier(a)=="zentryc.com",2000,"Not connected");
            Thread.Sleep(300);
        }
        using(var b=Dial()){
            // zt-node said nothing, so there is nothing to answer.
            Until(()=>Carrier(b)=="zentryc.com",2000,"Not connected");
            Thread.Sleep(5600);
            Need(Carrier(b)=="zentryc.com","A stream without a question was closed");
        }
        Until(()=>slots.CurrentCount>=5,2000,"Not released");
        Need(Held(home)==null,"The device ended the streams, not the gateway");
    }
    static void GrowsPenalties(){
        const string g="https://gw-east.zentryc.com/zt-cloud/v1";
        foreach(int wait in new[]{15000,30000,60000,120000,120000}){
            long now=Tick();
            Penalise(g,now);
            Penalise(g,now-1);
            Need(retryAt[g].Until-retryAt[g].Since==wait,"Not "+wait+" ms");
            Thread.Sleep(5);
        }
        Penalise(home.Url,Tick());AvoidDirect(Tick());
        Need(directRetry>Tick()+59000,"No pause for the direct path");
        long before=Tick();
        Thread.Sleep(5);
        NetworkChanged();
        Need(retryAt.Count==0&&directRetry==0,"Penalties outlived the network");
        Penalise(g,before);AvoidDirect(before);
        Need(retryAt.Count==0&&directRetry==0,"A failure on the old network counts on the new one");
        Penalise(g,Tick());
        Need(retryAt[g].Until-retryAt[g].Since==15000,"The count outlived the network");
    }
    // Takes 11 seconds and runs beside other tests, with its own gateways.
    static Action Silence(){
        var names=new[]{"gw-mute.zentryc.com","gw-live.zentryc.com","gw-idle.zentryc.com"};
        var g=names.Select(n=>new Gateway(n){Derived=true}).ToArray();
        var c=new Caller[3];
        for(int i=0;i<3;i++){
            directories=new[]{g[i].Url};
            c[i]=Dial();
            Need(c[i].Echo(Hello()),"No answer");
        }
        // An adapter comes up, perhaps that of ZenTrust itself. The streams
        // go on, and how they do afterwards counts.
        NetworkChanged();
        Thread.Sleep(5);
        foreach(var caller in c)Need(caller.Echo(Hello()),"No answer after the change");
        Fresh();
        g[0].Mode="silent";
        var work=Task.Run(()=>{
            for(int i=0;i<3;i++){
                Thread.Sleep(3550);
                c[0].Send(Hello());
                if(i<2)Need(c[1].Echo(Hello()),"The live stream broke");
            }
            // A link that works may just not have answered yet.
            g[1].Mode="silent";
            c[1].Send(Hello());
            // The farewell of TLS after a long time without traffic.
            g[2].Mode="silent";
            c[2].Send(Hello(24));
            Need(Carrier(c[0])==names[0]&&Carrier(c[1])==names[1]&&Carrier(c[2])==names[2],"Open streams are not named");
            foreach(var caller in c)caller.Dispose();
            Until(()=>c.All(x=>Carrier(x)==""),3000,"Ended streams are still named");
            Need(silenced.Contains(g[0].Url),"A dead link was not noticed");
            Need(!silenced.Contains(g[1].Url)&&!silenced.Contains(g[2].Url),"A good gateway was blamed");
        });
        return ()=>{
            try{work.Wait();}
            catch(AggregateException e){throw e.InnerException;}
        };
    }
    static List<string> silenced {get{lock(monitor)return retryAt.Keys.ToList();}}

    static void KeepsStateOfOpenStream(){
        using(var a=Dial()){
            Need(a.Echo(Hello()),"No answer");
            string before=Shared("connection.txt");
            home.Down=west.Down=true;
            using(var b=Dial())Need(b.Read(1,4000)==null,"A stream without a gateway");
            home.Down=west.Down=false;home.Mode="refuse";west.Mode="refuse";
            using(var b=Dial())Need(b.Read(1,4000)==null,"A stream without a session");
            Until(()=>slots.CurrentCount==7,2000,"Slots");
            Need(Shared("connection.txt")==before&&Carrier(a)=="zentryc.com"&&Streams().Count==1,"A failure hides an open stream");
            home.Mode="answer";
            Need(a.Echo(Hello()),"The open stream broke");
        }
        Idle();
        home.Down=west.Down=true;
        using(var c=Dial())Need(c.Read(1,4000)==null,"A stream without a gateway");
        Until(()=>State()=="IOException",1000,"The failure is not recorded");
        Idle();
    }

    // --- raw direct path for older controllers ---

    static void WatchesDirectPath(){
        var raw=new Controller("8.8.8.8");
        home.Change=reply=>reply["candidate"]="https://8.8.8.8:8443";
        byte[] first=Hello(),second=Hello(),third=Hello();
        raw.Mode="silent";
        using(var a=Dial()){
            a.Send(first);
            Until(()=>Carrier(a)=="direct/127.0.0.1",2000,"The direct path is not named");
            Need(a.Read(1,6000)==null&&a.Age>2800&&a.Age<4500,"Left after "+a.Age+" ms");
            Need(directRetry>Tick()+50000,"No pause for the direct path");
        }
        raw.Mode="answer";
        using(var b=Dial())Need(b.Echo(second)&&Carrier(b)=="zentryc.com","The gateway was not used");
        Need(raw.Taken().Single().SequenceEqual(first)&&home.Taken().Single().SequenceEqual(second),"Bytes were sent again");
        directRetry=0;
        using(var c=Dial()){
            Need(c.Echo(third)&&Carrier(c)=="direct/127.0.0.1"&&State()=="direct","The direct path is not used");
            Thread.Sleep(3100);
            Need(c.Echo(Hello()),"The direct path broke");
        }
        Until(()=>raw.Taken().Count==1||slots.CurrentCount>=5,2000,"Not released");
        Thread.Sleep(100);
        Need(directRetry==0,"A good direct path was punished");
        using(var d=Dial())Need(d.Echo(Hello()),"No answer");
        Until(()=>directRetry>Tick()+50000,1000,"A short direct stream was not punished");
        foreach(var local in new[]{"https://192.168.1.10:8443","https://10.0.0.1:8443","https://127.0.0.1:8443"}){
            directRetry=0;raw.Taken();
            home.Change=reply=>reply["candidate"]=local;
            using(var e=Dial())Need(e.Echo(Hello())&&Carrier(e)=="zentryc.com"&&directRetry==0,"A private address was tried");
        }
    }

    // --- profiles without a controller ID ---

    static readonly string[] kept={"link.bin","epoch",@"..\enrolment.json"};
    static string FileOf(string name){return Path.Combine(dir,name);}
    static string Legacy(string url="https://zentryc.com/zt-cloud/v1",string more=""){
        return "{\"id\":\""+Station+"\",\"network\":\""+Network+"\",\"url\":\""+url+
            "\",\"direct\":\"\",\"listen\":\"41844\",\"pin\":\""+Pin+"\",\"note\":\"a & <b> \\\"c\\\" \\u00e9\",\"number\":7,\"flag\":true,\"none\":null"+more+"}";
    }
    static void Install(string link,bool enrolment=true){
        foreach(var name in new[]{"link.json","link.json.new","link.json.pre065","regions.json",kept[2]})File.Delete(FileOf(name));
        File.WriteAllText(FileOf("link.json"),link,utf);
        File.WriteAllBytes(FileOf(kept[0]),new byte[]{1,2,3});
        File.WriteAllText(FileOf(kept[1]),"1",utf);
        if(enrolment)File.WriteAllText(FileOf(kept[2]),"{\"controller\":\"https://127.0.0.1:41844\",\"pin\":\""+Pin+"\"}",utf);
        foreach(var g in new[]{home,west}){g.Forge=false;g.Change=null;g.Error=null;}
        west.Derived=false;
        enrolled=false;controller=null;automatic=false;high=1;
        Need(Load(),"The profile was refused");
    }
    static bool Resolves(string directory){
        try{return Resolve(directory).GetAwaiter().GetResult().Mode=="nat";}
        catch(Exception){return false;}
    }
    static Dictionary<string,object> Link(){return new JavaScriptSerializer().Deserialize<Dictionary<string,object>>(File.ReadAllText(FileOf("link.json")));}
    static List<string> Kept(){return kept.Select(n=>File.Exists(FileOf(n))?Hex(File.ReadAllBytes(FileOf(n))):"").ToList();}

    static void Learns(string link,string backup=null){
        var same=Kept();
        Need(Resolves(baseUri),"No route while learning");
        Need(controller==Tenant&&automatic,"The new controller ID is not used");
        var old=new JavaScriptSerializer().Deserialize<Dictionary<string,object>>(link);
        var now=Link();
        foreach(var item in old)if(item.Key!="controller")Need(now.ContainsKey(item.Key)&&Object.Equals(now[item.Key],item.Value),"Lost "+item.Key);
        Need((string)now["controller"]==Tenant&&(old.ContainsKey("regional")||(string)now["regional"]=="")&&
            now.Count==old.Keys.Union(new[]{"controller","regional"}).Count(),"Wrong fields");
        Need(File.ReadAllText(FileOf("link.json.pre065"))==(backup??link),"Wrong backup");
        Need(Kept().SequenceEqual(same)&&!File.Exists(FileOf("link.json.new")),"Other files changed");
    }
    static void MigratesLegacyProfile(){
        Install(Legacy());
        Need(String.IsNullOrEmpty(controller)&&!automatic&&directories.Length==1,"Not a legacy profile");
        Learns(Legacy());
        // Regions work at once, with the key that is made for them ...
        Need(directories.SequenceEqual(new[]{home.Url,west.Url}),"No automatic region");
        west.Derived=true;
        Need(Resolves(west.Url)&&west.Error==null,"The region did not accept this station");
        // ... a second reply changes nothing, and a restart reads the same.
        var written=File.ReadAllBytes(FileOf("link.json"));
        Need(Resolves(home.Url)&&File.ReadAllBytes(FileOf("link.json")).SequenceEqual(written),"Written again");
        controller=null;automatic=false;directories=null;
        Need(Load()&&controller==Tenant&&automatic&&directories.Length==2,"The new profile does not load");
        Need(Resolves(home.Url)&&Resolves(west.Url),"The new profile does not work");
        home.Change=reply=>reply["controller"]=new string('b',32);
        Need(!Resolves(home.Url)&&File.ReadAllBytes(FileOf("link.json")).SequenceEqual(written),"Another controller was accepted");

        // Values that are already there stay.
        string some=Legacy(more:",\"regional\":\""+west.Url+"\",\"preferDirect\":\"0\"");
        Install(some);Learns(some);
        Need((string)Link()["regional"]==west.Url,"Lost the region");
        some=Legacy(more:",\"regional\":\"\",\"controller\":\"\"");
        Install(some);Learns(some);

        // Someone put the old file back: the first backup stays.
        Install(Legacy());
        File.WriteAllText(FileOf("link.json.pre065"),"first");
        Learns(Legacy(),"first");

        // The process was ended between the two renames of Windows.
        Install(Legacy());Learns(Legacy());
        File.Delete(FileOf("link.json"));
        controller=null;automatic=false;
        Need(Load()&&String.IsNullOrEmpty(controller),"The profile is lost");
        Learns(Legacy());
    }
    static void KeepsUnverifiedProfile(){
        Action<string,string,bool,Action> stays=(what,link,route,arrange)=>{
            Install(link);
            string from=home.Url;
            arrange();
            if(what=="region")from=west.Url;
            if(what=="origin")from=baseUri;
            var bytes=File.ReadAllBytes(FileOf("link.json"));
            var same=Kept();
            Need(Resolves(from)==route,what+": the route changed");
            Need(String.IsNullOrEmpty(controller)&&!automatic&&directories.Length==1,what+": something was learned");
            Need(File.ReadAllBytes(FileOf("link.json")).SequenceEqual(bytes)&&Kept().SequenceEqual(same),what+": files changed");
            Need(!File.Exists(FileOf("link.json.pre065"))&&!File.Exists(FileOf("link.json.new"))&&!File.Exists(FileOf("regions.json")),what+": files were added");
        };
        string old=Legacy();
        stays("MAC",old,false,()=>home.Forge=true);
        stays("pin",old,false,()=>home.Change=r=>r["pin_digest"]=Hash("sha256/another"));
        stays("network",old,false,()=>home.Change=r=>r["network"]="ffffffffffffffff");
        stays("expiry",old,false,()=>home.Change=r=>r["expires"]=Now()-1);
        stays("epoch",old,false,()=>high=2);
        stays("region",old,true,()=>{});
        foreach(var id in new object[]{null,"",7,Tenant.ToUpperInvariant(),Tenant.Substring(1),Tenant+"0",Tenant+"\n",Tenant.Substring(1)+"g",new[]{Tenant}})
            stays("ID "+id,old,true,()=>home.Change=r=>r["controller"]=id);
        stays("no ID",old,true,()=>home.Change=r=>r.Remove("controller"));
        stays("bad regions",old,true,()=>home.Change=r=>r["regions"]=new[]{"https://gw-west.example.org/zt-cloud/v1"});
        foreach(var url in new[]{"https://zentryc.com.example.org/zt-cloud/v1","https://portal.zentryc.com/zt-cloud/v1"}){
            var other=new Gateway(new Uri(url).Host);
            stays("origin",Legacy(url),true,()=>{});
            Need(other.Error==null,"Wrong proof");
        }
        stays("another profile",old,true,()=>File.WriteAllText(FileOf("link.json"),old.Replace(Station,Tenant),utf));
        stays("not enrolled",old,true,()=>enrolled=false);
        Install(old,false);
        Need(!enrolled&&Resolves(home.Url)&&File.ReadAllText(FileOf("link.json"))==old&&String.IsNullOrEmpty(controller),"Learned before enrolment");
        // A file that cannot be replaced now is replaced another time.
        FileStream held=null;
        try{stays("in use",old,true,()=>held=new FileStream(FileOf("link.json"),FileMode.Open,FileAccess.Read,FileShare.Read));}
        finally{if(held!=null)held.Dispose();}
        Learns(old);
    }

    internal static int Test(string root){
        root=Path.Combine(root,"profile");
        dir=Path.Combine(root,"Gateway");
        Directory.CreateDirectory(dir);
        key=new byte[32];
        using(var source=RandomNumberGenerator.Create())source.GetBytes(key);
        home=new Gateway("zentryc.com");west=new Gateway("gw-west.zentryc.com");
        ServicePointManager.DefaultConnectionLimit=16;
        int failed=0;
        Action<string,Action> run=(name,test)=>{
            var time=Stopwatch.StartNew();
            string result="ok";
            try{Fresh();test();Need(home.Error==null&&west.Error==null,home.Error+west.Error);}
            catch(Exception e){
                failed++;
                result="FAILED: "+(e is AggregateException?e.InnerException:e).Message;
            }
            Console.WriteLine("{0,-28}{1,6:0.0} s  {2}",name,time.Elapsed.TotalSeconds,result);
        };
        try{
            run("DiscoveryChecks",()=>DiscoveryChecks.Check(""));
            run("MigratesLegacyProfile",MigratesLegacyProfile);
            run("KeepsUnverifiedProfile",KeepsUnverifiedProfile);
            run("GrowsPenalties",GrowsPenalties);
            File.WriteAllText(Path.Combine(dir,"streams.json"),"{\"1\":\"gw-old.zentryc.com\"}");
            // Below the ports that Windows hands out. Another program can
            // still have the first choice.
            Task server=null;
            var random=new Random();
            for(int i=0;i<50&&(server==null||server.IsFaulted);i++){
                listen=random.Next(20000,45000);
                server=Listen();
            }
            run("StartsEmpty",()=>Need(!server.IsCompleted&&Shared("streams.json")=="{}","Old streams are still named"));
            run("NamesEveryStream",NamesEveryStream);
            run("OutlivesLateLimit",OutlivesLateLimit);
            run("ManyAtOnce",ManyAtOnce);
            run("WorksWithoutTheFile",WorksWithoutTheFile);
            Action silence=null;
            run("Silence begins",()=>silence=Silence());
            run("LeavesClosingGateway",LeavesClosingGateway);
            run("MovesOnBeforeAnyByte",MovesOnBeforeAnyByte);
            run("TriesPenalisedOnes",TriesPenalisedOnes);
            run("WaitsForSlowGateway",WaitsForSlowGateway);
            run("WatchesDirectPath",WatchesDirectPath);
            run("DoesNotBlameGateway",DoesNotBlameGateway);
            if(silence!=null)run("Silence ends",silence);
            run("LeavesDeadLink",LeavesDeadLink);
            run("KeepsStateOfOpenStream",KeepsStateOfOpenStream);
            run("SurvivesAbortedCallers",SurvivesAbortedCallers);
            run("Listening",()=>Need(!server.IsCompleted,"The bridge stopped"));
        }finally{
            foreach(var name in new[]{"link.json","link.json.new","link.json.pre065","regions.json","streams.json","streams.json.new","connection.txt"}.Concat(kept))
                File.Delete(FileOf(name));
            Directory.Delete(dir);Directory.Delete(root);
        }
        Console.WriteLine(failed==0?"Bridge tests passed":failed+" bridge tests failed");
        return failed==0?0:1;
    }
}
