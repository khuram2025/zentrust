using System;
using System.Collections.Generic;
using System.IO;
using System.Reflection;
using System.Web.Script.Serialization;
using Microsoft.Win32;

// Unsigned checks of what the service tells the client window about the
// controller. Test-Control.ps1 compiles the service with a private folder and
// registry key, and without a way to change Windows settings.
class ControlTest {
    const string network="0123456789abcdef";
    const BindingFlags hidden=BindingFlags.NonPublic|BindingFlags.Static|BindingFlags.Instance;
    static readonly JavaScriptSerializer json=new JavaScriptSerializer();
    static long Now(){return DateTimeOffset.UtcNow.ToUnixTimeSeconds();}
    static void Check(bool ok,string what){if(!ok)throw new Exception(what);}
    static Dictionary<string,object> Data(string text){return json.Deserialize<Dictionary<string,object>>(text);}
    static Dictionary<string,string> View(string control,bool fresh=true){
        return ConnectService.ControlView(Data("{\"map_expires_at\":"+(Now()+600)+",\"control\":"+control+"}"),fresh,Now());
    }
    static void Same(Dictionary<string,string> view,string key,string expected){
        string value;
        Check(view.TryGetValue(key,out value)&&value==expected,key+" is '"+value+"', expected '"+expected+"'");
    }

    static void Paths(){
        long now=Now();
        var view=View("{\"connected\":true,\"path\":\"gateway\",\"gateway\":\"GW-Example.net\",\"since\":"+(now-60)+
            ",\"answered_at\":"+(now-2)+",\"rtt_us\":38400,\"fallback\":\"timed_out\",\"direct_checked_at\":"+(now-9)+
            ",\"recovery\":{\"passed\":2,\"needed\":3}}");
        Same(view,"control_connected","1");
        Same(view,"control_path","gateway");
        Same(view,"control_gateway","gw-example.net");
        Same(view,"control_rtt","39");
        Same(view,"control_since",(now-60).ToString());
        Same(view,"control_checked",(now-2).ToString());
        Same(view,"control_direct_checked",(now-9).ToString());
        Same(view,"control_reason","timed_out");
        Same(view,"control_recovery","2/3");
        Check(Int64.Parse(view["policy_until"])>now,"The signed policy's end is missing");

        view=View("{\"connected\":true,\"path\":\"lan\",\"remote\":\"192.0.2.77:41640\",\"rtt_us\":999}");
        Same(view,"control_path","lan");
        Same(view,"control_rtt","<1");
        foreach(string key in new[]{"control_gateway","control_since","control_checked","control_direct_checked","control_reason","control_recovery"})
            Same(view,key,"");
        Check(!json.Serialize(view).Contains("192.0.2.77"),"An address of the controller was published");
        Same(View("{\"connected\":true,\"rtt_us\":1000}"),"control_rtt","1");
        // Codes of a later version pass, so the window can name them neutrally.
        view=View("{\"connected\":true,\"path\":\"satellite\",\"fallback\":\"blocked_by_rain\"}");
        Same(view,"control_path","satellite");
        Same(view,"control_reason","blocked_by_rain");

        // An open connection counts only once the controller answered on it.
        view=View("{\"connected\":false,\"path\":\"wan\",\"since\":"+(now-60)+",\"rtt_us\":5,\"answered_at\":"+(now-30)+
            ",\"recovery\":{\"passed\":1,\"needed\":3}}");
        foreach(string key in new[]{"control_connected","control_rtt","control_since","control_recovery"})Same(view,key,"");
        Same(view,"control_path","wan");
        Same(view,"control_checked",(now-30).ToString());
        Console.WriteLine("Passed direct, gateway, later and lost paths without addresses");

        view=View("{\"connected\":true,\"path\":\"gateway\",\"gateway\":\"gw-example.net\",\"since\":"+(now-60)+",\"answered_at\":"+(now-30)+
            ",\"rtt_us\":5,\"fallback\":\"refused\",\"recovery\":{\"passed\":1,\"needed\":3}}",false);
        foreach(var item in view)if(item.Key!="control_checked"&&item.Key!="policy_until")
            Check(item.Value=="","A stale status shows "+item.Key);
        Same(view,"control_checked",(now-30).ToString());
        Console.WriteLine("Passed stale status without a connection");

        foreach(string old in new[]{"{}","{\"control\":null}","{\"control\":[]}","{\"control\":\"lan\"}","{\"control\":7}"})
            foreach(string key in ConnectService.ControlView(Data(old),true,now).Keys)
                Check(!key.StartsWith("control_"),"Older status has "+key);
        Check(ConnectService.ControlView(null,true,now).Count==1,"No status");
        Console.WriteLine("Passed older status without control data");
    }

    static void Hostile(){
        string[] junk={"null","true","\"1\"","\"9999999999\"","-1","0.5","1e30","99999999999999999999999999","9223372036854775807","[1]","{\"a\":1}"};
        foreach(string raw in junk){
            var view=View("{\"connected\":"+(raw=="true"?"\"true\"":raw)+",\"rtt_us\":5}");
            Same(view,"control_connected","");
            Same(view,"control_rtt","");
            view=View("{\"connected\":true,\"path\":"+raw+",\"gateway\":"+raw+",\"since\":"+raw+",\"answered_at\":"+raw+
                ",\"rtt_us\":"+raw+",\"fallback\":"+raw+",\"direct_checked_at\":"+raw+",\"recovery\":"+raw+"}");
            foreach(var item in view)if(item.Key!="control_connected"&&item.Key!="policy_until")
                Check(item.Value=="",raw+" in "+item.Key+" gave "+item.Value);
            var state=Data("{\"map_expires_at\":"+raw+",\"state\":\"up\"}");
            Check(ConnectService.ControlView(state,true,Now())["policy_until"]=="","Policy end from "+raw);
            Check(ConnectService.Standing(state,Now(),99)=="","Policy state from "+raw);
        }
        foreach(string count in new[]{"{}","{\"passed\":1}","{\"passed\":4,\"needed\":3}","{\"passed\":-1,\"needed\":3}",
            "{\"passed\":1,\"needed\":0}","{\"passed\":1,\"needed\":1000}","{\"passed\":\"1\",\"needed\":\"3\"}"})
            Same(View("{\"connected\":true,\"recovery\":"+count+"}"),"control_recovery","");
        foreach(string name in new[]{"192.0.2.7","192.0.2.7:443","2001:db8::1","0x7f.1","gw example","gw.example.net/x","https://gw.example.net",
            "gw\nexample.net","gw-example.net\n","gw\u202eexample.net","<b>gw</b>","-gw.example.net","gw-.example.net","gw..example.net",".","",
            "gw\u0000.net",new string('a',64)+".net",new string('a',100000),String.Join(".",new string[64]).Replace(".","abc.")+"net"}){
            var view=View(json.Serialize(new {connected=true,path="gateway",gateway=name}));
            Same(view,"control_gateway","");
            Same(view,"control_path","gateway");
        }
        string longest=String.Join(".",new[]{new string('a',63),new string('b',63),new string('c',63),new string('d',61)});
        Check(longest.Length==253,"Test name");
        Same(View(json.Serialize(new {connected=true,path="gateway",gateway=longest})),"control_gateway",longest);
        foreach(string code in new[]{"LAN","lan ","lan\n","a b","<i>","no-address","\u0000",new string('a',33),new string('a',100000)}){
            var view=View(json.Serialize(new {connected=true,path=code,fallback=code}));
            Same(view,"control_path","");
            Same(view,"control_reason","");
        }
        // The clock was set back, or the file comes from another time.
        var late=View("{\"connected\":true,\"since\":"+(Now()+9000)+",\"answered_at\":"+(Now()+9000)+"}");
        Same(late,"control_since","");Same(late,"control_checked","");
        Console.WriteLine("Passed wrong types, huge numbers, control characters, markup and long names");
    }

    static void Policy(){
        long now=Now();
        Func<string,long,double,string> standing=(state,until,silent)=>
            ConnectService.Standing(Data("{\"state\":\""+state+"\",\"map_expires_at\":"+(until==0?"null":until.ToString())+"}"),now,silent);
        Check(standing("up",now+600,0)==""&&standing("up",now+600,9)=="","A short reconnect must not look offline");
        Check(standing("up",now+600,11)=="Working offline","A silent controller");
        Check(standing("up",now,0)=="Policy expired"&&standing("up",now-1,99)=="Policy expired","Expired map still in the status");
        Check(standing("map_expired",0,0)=="Policy expired","Expired map");
        foreach(string state in new[]{"waiting_for_map","pending_approval","access_ended","revoked","","UP"})
            Check(standing(state,now+600,99)==""&&standing(state,now-1,99)=="",state+" keeps its own meaning");
        Check(ConnectService.Standing(null,now,99)=="","No status");
        string end=DateTimeOffset.FromUnixTimeSeconds(now+600).LocalDateTime.ToString("g");
        string offline=ConnectService.PolicyNotice("Working offline",now+600),expired=ConnectService.PolicyNotice("Policy expired",0);
        Check(offline.Contains("cannot be reached")&&offline.Contains("until "+end)&&offline.Contains("keeps trying"),offline);
        Check(expired.Contains("paused until the controller is reached")&&!expired.Contains("stay reachable"),expired);
        string clock=ConnectService.PolicyNotice("Policy expired",0,true);
        Check(clock.Contains("paused")&&clock.Contains("date and time")&&!clock.Contains("reached"),clock);
        // The device itself may be let in for a shorter time than the policy.
        Func<string,string> ends=access=>ConnectService.ControlView(Data("{\"map_expires_at\":"+(now+600)+",\"access_until\":"+access+"}"),true,now)["policy_until"];
        Check(ends((now+60).ToString())==(now+60).ToString(),"The end of this device's access");
        foreach(string other in new[]{"null","0","\"5\"",(now+9000).ToString()})Check(ends(other)==(now+600).ToString(),"Policy end with access until "+other);
        Console.WriteLine("Passed grace, offline and expired policy with their notices");
    }

    static object Get(ConnectService service,string name){return typeof(ConnectService).GetField(name,hidden).GetValue(service);}
    static void Set(ConnectService service,string name,object value){typeof(ConnectService).GetField(name,hidden).SetValue(service,value);}
    // The whole way from the status file to the registry, with the service's
    // own rules. DNS counts as applied, so nothing is started.
    static void Published(string dir){
        Check((string)Get(null,"root")==Path.Combine(AppDomain.CurrentDomain.BaseDirectory,"state")&&
            ((string)typeof(ConnectService).GetField("RegPath",hidden).GetRawConstantValue()).StartsWith(@"SOFTWARE\ZenTrustUITest-"),"Not a private service");
        string path=Path.Combine(dir,"state");
        File.WriteAllText(Path.Combine(path,"enrolment.json"),"{\"device_id\":\"d1\",\"overlay_ip\":\"10.20.0.7\"}");
        File.WriteAllText(Path.Combine(path,"Gateway","link.json"),"{\"network\":\""+network+"\",\"url\":\"https://directory.example.net/v1\"}");
        File.WriteAllText(Path.Combine(path,"Gateway","connection.txt"),"2026-01-02T03:04:05.0000000Z nat");
        var service=new ConnectService();
        const string session="11111111-2222-3333-4444-555555555555";
        string file=Path.Combine(path,"status.json"),regPath=(string)typeof(ConnectService).GetField("RegPath",hidden).GetRawConstantValue();
        var publish=typeof(ConnectService).GetMethod("Publish",hidden);
        Func<string,bool,Dictionary<string,string>> show=(status,running)=>{
            if(status!=null)File.WriteAllText(file,status);
            publish.Invoke(null,new object[]{running,service});
            using(var key=Registry.CurrentUser.OpenSubKey(regPath))
                return json.Deserialize<Dictionary<string,string>>((string)key.GetValue("View"));
        };
        // state, session, routes, control and seconds until the policy ends
        Func<string,string,string,string,long,string> map=(state,received,routes,control,left)=>
            "{\"state\":\""+state+"\",\"networks\":"+(state=="up"?"{\""+network+"\":\"West office\"}":"{}")+
            ",\"adapters\":{\""+network+"\":[\"10.20.0.7\",\"10.20.0.0/24\"]},\"peers\":[{\"name\":\"nas\",\"path\":\"direct 192.0.2.9:1\",\"direct_rtt_us\":900}]"+
            (received==""?"":",\"connect_session\":\""+received+"\"")+(routes==""?"":",\"connect_routes\":"+routes)+
            (control==""?"":",\"control\":"+control)+",\"map_expires_at\":"+(left==0?"null":(Now()+left).ToString())+"}";
        const string routed="[\"10.30.0.0/24\",\"10.31.0.0/24\"]";
        string answers="{\"connected\":true,\"path\":\"lan\",\"remote\":\"192.0.2.77:41640\",\"rtt_us\":700,\"answered_at\":"+Now()+",\"since\":"+Now()+"}";
        string silent="{\"connected\":false,\"path\":\"lan\",\"answered_at\":"+Now()+",\"fallback\":\"timed_out\"}";
        Action quiet=()=>{Set(service,"silent",Late());};

        Set(service,"session",session);Set(service,"lastDns","{}");
        Set(service,"recheck",DateTime.UtcNow.AddMinutes(5));
        Set(service,"appliedSession",session);Set(service,"appliedRoutes",routed);
        var view=show(map("up",session,routed,answers,600),true);
        Same(view,"status","Connected");Same(view,"control_path","lan");Same(view,"control_rtt","<1");
        Same(view,"route","Direct TLS");Same(view,"routes","2");Same(view,"notice","");
        Check(DateTimeOffset.Parse(view["last"])>DateTimeOffset.UtcNow.AddMinutes(-1),"Start of the session for an older tray");
        Check(!json.Serialize(view).Contains("192.0.2."),"Published an address");

        // Connected still needs this session's map and its applied routes
        // and names, each of them.
        Set(service,"failedDns","{}");Set(service,"retryDns",DateTime.UtcNow.AddMinutes(5));
        foreach(var lacking in new[]{new object[]{"appliedRoutes","[]",routed},new object[]{"appliedSession","",session},new object[]{"lastDns",null,"{}"}}){
            Set(service,(string)lacking[0],lacking[1]);
            Same(show(null,true),"status","Syncing");
            Set(service,(string)lacking[0],lacking[2]);
            Same(show(null,true),"status","Connected");
        }

        view=show(map("up","","",silent,600),true);
        Same(view,"status","Syncing");Same(view,"control_connected","");
        quiet();
        view=show(null,true);
        Same(view,"status","Working offline");Same(view,"routes","2");Same(view,"dns","0");Same(view,"address","10.20.0.7");
        Same(view,"route","");Check(view["notice"].Contains("stay reachable"),view["notice"]);
        Check(!view.ContainsKey("duration"),"Offline counts as connected time");
        // An older agent without control data is judged by the session alone.
        Same(show(map("up","","","",600),true),"status","Working offline");
        // The controller answers but the policy is not there yet.
        Same(show(map("up","","",answers,600),true),"status","Syncing");
        Same(show(map("up","","",silent,600),true),"status","Syncing");
        // A network change starts a new attempt with its own grace.
        quiet();Same(show(null,true),"status","Working offline");
        Set(service,"session",session.Replace('1','2'));
        Same(show(null,true),"status","Syncing");
        quiet();Same(show(null,true),"status","Working offline");
        // Without an uplink that is what the window says, however long.
        Set(service,"session","");show(null,true);
        quiet();Same(show(null,true),"status","Reconnecting");
        Set(service,"session",session);show(null,true);quiet();
        // Names that were not applied are not reported as applied.
        Set(service,"lastDns","{\"other.example\":\"10.0.0.1\"}");
        view=show(null,true);
        Same(view,"status","Working offline");Check(!view.ContainsKey("dns"),"DNS that is not in force");
        Set(service,"lastDns","{}");quiet();
        view=show(map("up","","",silent,600).Replace("\"map_expires_at\"","\"access_until\":"+(Now()+60)+",\"map_expires_at\""),true);
        Same(view,"status","Working offline");
        Check(view["notice"].Contains("until "+DateTimeOffset.FromUnixTimeSeconds(Int64.Parse(view["policy_until"])).LocalDateTime.ToString("g"))&&
            Int64.Parse(view["policy_until"])<=Now()+60,view["notice"]);
        quiet();
        view=show(map("map_expired","","",silent,0),true);
        Same(view,"status","Policy expired");Check(view["notice"].Contains("paused"),view["notice"]);
        Check(!view.ContainsKey("routes"),"Routes after the policy ended");
        // The controller answers, so the network is not what is wrong.
        view=show(map("map_expired","","",answers,0),true);
        Same(view,"status","Policy expired");Same(view,"control_connected","1");Check(view["notice"].Contains("date and time"),view["notice"]);
        show(map("map_expired","","",silent,0),true);
        quiet();show(map("up","","",silent,600),true);quiet();view=show(null,true);
        Check(view["status"]=="Working offline"&&!view.ContainsKey("routes"),"Routes of an ended policy came back unchecked");
        // Nothing stored after a restart: still syncing, but say why.
        show(map("up","","",answers,600),true);
        view=show(map("waiting_for_map","","",silent,0),true);
        Same(view,"status","Syncing");Check(view["notice"].StartsWith("Checking"),view["notice"]);
        quiet();view=show(null,true);
        Same(view,"status","Syncing");Check(view["notice"].Contains("no valid policy"),view["notice"]);
        quiet();view=show(map("revoked","","",silent,0),true);
        Same(view,"status","Syncing");Check(view["notice"].StartsWith("Checking"),view["notice"]);
        quiet();Same(show(map("access_ended","","",silent,600),true),"status","Access ended");
        quiet();Same(show(map("pending_approval","","",silent,600),true),"status","Awaiting approval");
        // The device was taken out of this network, or never let in.
        quiet();Same(show(map("up","","",silent,600).Replace("\""+network+"\":\"West office\"",""),true),"status","Awaiting approval");
        quiet();show(map("up","","",silent,600),true);quiet();
        Set(service,"paused",true);
        view=show(null,false);
        Same(view,"status","Disconnected");Same(view,"notice","");Same(view,"control_connected","");
        Set(service,"paused",false);
        // The agent stopped writing.
        File.WriteAllText(file,map("up",session,routed,answers,600));
        File.SetLastWriteTimeUtc(file,DateTime.UtcNow.AddSeconds(-30));
        view=show(null,true);
        Same(view,"status","Syncing");Same(view,"control_connected","");Same(view,"control_rtt","");Same(view,"route","");
        // The agent was started again and has not written yet.
        File.WriteAllText(file,map("up",session,routed,answers,600));
        File.SetLastWriteTimeUtc(file,DateTime.UtcNow.AddSeconds(-4));
        Same(show(null,true),"control_connected","1");
        Set(service,"launched",DateTime.UtcNow.AddSeconds(-2));
        view=show(null,true);
        Same(view,"status","Syncing");Same(view,"control_connected","");Same(view,"control_path","");Same(view,"route","");
        File.WriteAllText(file,map("up","","","",600));
        Same(show(null,true),"route","Encrypted NAT tunnel");
        Same(show(null,true),"last","2026-01-02T03:04:05.0000000Z");
        Console.WriteLine("Passed published states: connected, syncing, offline, expired, paused, stale and an older agent");
    }
    // A stopwatch that has been running for a minute.
    static System.Diagnostics.Stopwatch Late(){
        var clock=System.Diagnostics.Stopwatch.StartNew();
        typeof(System.Diagnostics.Stopwatch).GetField("elapsed",hidden).SetValue(clock,60*System.Diagnostics.Stopwatch.Frequency);
        return clock;
    }
    static int Main(string[] args){
        Paths();
        Hostile();
        Policy();
        Published(AppDomain.CurrentDomain.BaseDirectory);
        return 0;
    }
}
