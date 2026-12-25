using System;
using Microsoft.Win32;
using System.Text;
using System.Net;
using System.Net.NetworkInformation;
using System.Security.Cryptography;
using System.Diagnostics;
using System.IO;
using System.ServiceProcess;
using System.Threading;
using System.Collections.Generic;
using System.Web.Script.Serialization;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Reflection;

[assembly: AssemblyVersion(BuildInfo.Version)]
class ConnectService : ServiceBase {
    static readonly string root = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),"ZenTrustConnect");
    static readonly string bin = AppDomain.CurrentDomain.BaseDirectory;
    readonly ManualResetEvent stop = new ManualResetEvent(false);
    Thread worker;
    static Process Launch(string name, string args) {
        var start=new ProcessStartInfo(Path.Combine(bin,name),args) {
            UseShellExecute=false,CreateNoWindow=true,WorkingDirectory=bin
        };
        if(name=="zt-node.exe"){
            start.EnvironmentVariables["ZT_CONNECT_UPDATES"]="1";
            start.EnvironmentVariables["ZT_CONNECT_SYNC"]="1";
            start.RedirectStandardInput=true;
        }
        return Process.Start(start);
    }
    // Only physical uplink changes should interrupt a control session.
    // In particular, creating a Wintun adapter must not cause a reconnect loop.
    static string Uplink(){
        var paths=new List<string>();
        foreach(var nic in NetworkInterface.GetAllNetworkInterfaces()){
            if(nic.OperationalStatus!=OperationalStatus.Up ||
               nic.NetworkInterfaceType==NetworkInterfaceType.Loopback ||
               nic.NetworkInterfaceType==NetworkInterfaceType.Tunnel ||
               (int)nic.NetworkInterfaceType==53)continue; // IF_TYPE_PROP_VIRTUAL
            var props=nic.GetIPProperties();
            foreach(var ip in props.UnicastAddresses){
                var addr=ip.Address;
                if(IPAddress.IsLoopback(addr)||addr.IsIPv6LinkLocal||addr.ToString().StartsWith("169.254."))continue;
                paths.Add(nic.Id+"/"+addr);
            }
            foreach(var gw in props.GatewayAddresses)paths.Add(nic.Id+">"+gw.Address);
        }
        paths.Sort(StringComparer.Ordinal);
        return String.Join(";",paths);
    }
    string uplink,session="";
    int resumed;
    protected override bool OnPowerEvent(PowerBroadcastStatus change){
        if(change==PowerBroadcastStatus.ResumeAutomatic || change==PowerBroadcastStatus.ResumeSuspend)
            Interlocked.Exchange(ref resumed,1);
        return true;
    }
    void CheckUplink(Process node){
        string next;
        try{next=Uplink();}catch(NetworkInformationException){return;}
        if(Interlocked.Exchange(ref resumed,0)==0 && next==uplink)return;
        uplink=next;
        session=next==""?"":Guid.NewGuid().ToString("D");
        node.StandardInput.WriteLine(session==""?"offline":session);
        node.StandardInput.Flush();
    }
    static void Close(Process p) {
        if(p==null)return;
        using(p) {
            try { if(!p.HasExited) {p.Kill();p.WaitForExit(5000);} }
            catch (InvalidOperationException) {}
        }
    }
    static void SecureProfile() {
        var acl = new DirectorySecurity();
        acl.SetAccessRuleProtection(true,false);
        var admins=new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid,null);
        var system=new SecurityIdentifier(WellKnownSidType.LocalSystemSid,null);
        acl.SetOwner(system);
        foreach(var sid in new[]{admins,system})
            acl.AddAccessRule(new FileSystemAccessRule(sid,FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit|InheritanceFlags.ObjectInherit,PropagationFlags.None,AccessControlType.Allow));
        if(!Directory.Exists(root))Directory.CreateDirectory(root,acl);
        var dir=new DirectoryInfo(root);
        if((dir.Attributes&FileAttributes.ReparsePoint)!=0)throw new IOException();
        var security=dir.GetAccessControl();
        var owner=security.GetOwner(typeof(SecurityIdentifier));
        if(!owner.Equals(system)&&!owner.Equals(admins))throw new UnauthorizedAccessException();
        foreach(FileSystemAccessRule r in security.GetAccessRules(true,true,typeof(SecurityIdentifier))) {
            if(r.AccessControlType==AccessControlType.Allow && !r.IdentityReference.Equals(system) &&
               !r.IdentityReference.Equals(admins))throw new UnauthorizedAccessException();
        }
    }
    const string RegPath=@"SOFTWARE\ZenTrust\Connect";
    const string Cloud="https://zentryc.com/zt-cloud/v1";
    static readonly UTF8Encoding utf=new UTF8Encoding(false);
    static string active="",notice="",phase="";
    static volatile bool updating;
    static bool Valid(string id){
        return id!=null && System.Text.RegularExpressions.Regex.IsMatch(id,@"\A[a-f0-9]{16}\z");
    }
    static string Get(string name){
        using(var key=Registry.LocalMachine.OpenSubKey(RegPath))return key==null?"":key.GetValue(name,"").ToString();
    }
    static void Put(string name,string value){
        using(var key=Registry.LocalMachine.CreateSubKey(RegPath))key.SetValue(name,value);
    }
    static string Profile(string id){
        if(id=="")return root;
        if(!Valid(id))throw new InvalidDataException();
        return Path.Combine(root,"Profiles",id);
    }
    static string Arguments(string id){return id==""?"":"--profile "+id;}
    static bool Enrolled(string dir){return File.Exists(Path.Combine(dir,"enrolment.json"));}
    static Dictionary<string,object> Read(string name){
        return new JavaScriptSerializer().Deserialize<Dictionary<string,object>>(File.ReadAllText(name,utf));
    }
    static string Field(Dictionary<string,object> data,string key){
        return data!=null && data.ContainsKey(key)?Convert.ToString(data[key]):"";
    }
    static string Network(string path){
        try {return Field(Read(Path.Combine(path,"Gateway","link.json")),"network");}
        catch(Exception){return "";}
    }
    static Dictionary<string,string> Profiles(){
        var items=new Dictionary<string,string>();
        string original=Network(root);
        if(Valid(original)&&Enrolled(root))items[original]="";
        var parent=Path.Combine(root,"Profiles");
        if(Directory.Exists(parent))foreach(string p in Directory.GetDirectories(parent)){
            string id=Path.GetFileName(p);
            if(Valid(id)&&Enrolled(p)&&Network(p)==id)items[id]=id;
        }
        return items;
    }
    // Use only the signed map projected into the protected status file by
    // the current agent. Never interpolate network input into PowerShell.
    internal static string DnsPlan(Dictionary<string,object> state,string network) {
        var rules=new SortedDictionary<string,string>(StringComparer.Ordinal);
        object all,rows;
        if(state!=null && Valid(network) && state.TryGetValue("split_dns",out all)){
            var configs=all as Dictionary<string,object>;
            if(configs!=null && configs.TryGetValue(network,out rows)){
                var data=rows as Dictionary<string,object>;
                if(data==null||data.Count>16)throw new InvalidDataException();
                foreach(var pair in data){
                    string name=pair.Key;
                    IPAddress addr;
                    if(name.Length>200 || !System.Text.RegularExpressions.Regex.IsMatch(name,
                        @"\A(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\z") ||
                        System.Text.RegularExpressions.Regex.IsMatch(name,@"(?:^|\.)(?:zentryc\.com|local|localhost|arpa|[0-9]+)\z") ||
                        !IPAddress.TryParse(pair.Value as string,out addr) ||
                        addr.AddressFamily!=System.Net.Sockets.AddressFamily.InterNetwork ||
                        addr.ToString()!=pair.Value as string)throw new InvalidDataException();
                    var b=addr.GetAddressBytes();
                    if(b[0]==0||b[0]==127||b[0]>=224||(b[0]==169&&b[1]==254)||addr.ToString()=="100.100.100.100")
                        throw new InvalidDataException();
                    rules.Add(name,addr.ToString());
                }
            }
        }
        return new JavaScriptSerializer().Serialize(rules);
    }
    // Only manage rules carrying our product marker. Leave mesh and admin
    // rules intact. A failed change is retried without stopping the tunnel.
    const string DnsCommand=@"
$ErrorActionPreference='Stop'
$tag='ZenTrust Connect split DNS v1'
$plan=ConvertFrom-Json -InputObject $env:ZT_DNS_PLAN
$existing=@(Get-DnsClientNrptRule)
$owned=@($existing | Where-Object Comment -eq $tag)
$other=@($existing | Where-Object Comment -ne $tag | ForEach-Object {$_.Namespace})
$keep=@()
try {
 foreach($r in $plan.PSObject.Properties){
  $names=@($r.Name,('.'+$r.Name))
  if($other -contains $names[0] -or $other -contains $names[1]){throw 'DNS rule conflict'}
  $match=$owned | Where-Object { $_.Namespace.Count -eq 2 -and $_.Namespace -contains $names[0] -and $_.Namespace -contains $names[1] -and ($_.NameServers -join ',') -eq $r.Value } | Select-Object -First 1
  if($match){$keep+=$match.Name}
  else {Add-DnsClientNrptRule -Namespace $names -NameServers $r.Value -Comment $tag}
 }
 foreach($item in $owned){if($keep -notcontains $item.Name){Remove-DnsClientNrptRule -Name $item.Name -Force}}
} catch {
 Get-DnsClientNrptRule | Where-Object Comment -eq $tag | Remove-DnsClientNrptRule -Force
 throw
}
# Read back the active Windows settings before acknowledging this session.
$actual=@(Get-DnsClientNrptRule | Where-Object Comment -eq $tag)
$entries=@($plan.PSObject.Properties | ForEach-Object {$_})
if($actual.Count -ne $entries.Count){throw 'DNS count mismatch'}
foreach($r in $entries){
 if(!($actual | Where-Object { $_.Namespace -contains $r.Name -and $_.Namespace -contains ('.'+$r.Name) -and ($_.NameServers -join ',') -eq $r.Value })){throw 'DNS readback failed'}
}
if($env:ZT_CONNECT_ROUTES){
 if($env:ZT_CONNECT_ROUTES.StartsWith('{')){
  $routes=ConvertFrom-Json -InputObject $env:ZT_CONNECT_ROUTES
  $interfaces=@($routes.PSObject.Properties | ForEach-Object {$_})
  if(!$interfaces.Count){exit 2}
  foreach($r in $interfaces){
   if($r.Name -notmatch '^zt-[a-f0-9]{12}$'){exit 2}
   $local=Get-NetIPAddress -InterfaceAlias $r.Name -AddressFamily IPv4 -ErrorAction Stop
   if(!$local -or $local.IPAddress -ne $r.Value.ip){exit 2}
   $installed=@(Get-NetRoute -InterfaceAlias $r.Name -AddressFamily IPv4 -ErrorAction Stop | Where-Object Protocol -eq 'NetMgmt' | ForEach-Object {$_.DestinationPrefix})
   foreach($prefix in $r.Value.prefixes){if($installed -notcontains $prefix){exit 2}}
   foreach($prefix in $installed){if($r.Value.prefixes -notcontains $prefix){exit 2}}
  }
  exit 0
 }
 $expected=@(ConvertFrom-Json -InputObject $env:ZT_CONNECT_ROUTES | ForEach-Object {$_})
 $installed=@(Get-NetRoute -InterfaceAlias ztp4 -AddressFamily IPv4 | Where-Object Protocol -eq 'NetMgmt' | ForEach-Object {$_.DestinationPrefix})
 foreach($prefix in $expected){if($installed -notcontains $prefix){exit 2}}
 foreach($prefix in $installed){if($expected -notcontains $prefix){exit 2}}
}";
    string lastDns=null,failedDns=null;
    DateTime retryDns=DateTime.MinValue;
    string appliedSession="",appliedRoutes="";
    DateTime recheck=DateTime.MinValue;
    readonly Stopwatch connectedFor=new Stopwatch();
    string timedSession="";
    bool paused;
    static string profileList,profileNames;
    static DateTime namesDue;
    // Inactive profiles have no live map. Use their last known display name
    // only in the picker. Commands always carry the validated network ID.
    static string ProfileNames(Dictionary<string,string> profiles,string ids){
        if(profileList==ids && DateTime.UtcNow<namesDue)return profileNames;
        var names=new Dictionary<string,string>();
        foreach(var item in profiles){
            try{
                var state=Read(Path.Combine(Profile(item.Value),"status.json"));
                var nets=state["networks"] as Dictionary<string,object>;
                string name=Field(nets,item.Key);
                if(name.Length>0 && name.Length<=200)names[item.Key]=name;
            }catch(Exception){ /* An old or incomplete profile still works by ID. */ }
        }
        profileNames=new JavaScriptSerializer().Serialize(names);
        profileList=ids;namesDue=DateTime.UtcNow.AddSeconds(30);
        return profileNames;
    }
    // Use the selected network's signed verdict. A warning during grace does
    // not imply a block, and an older controller may send no health data.
    internal static string HealthSummary(Dictionary<string,object> state,string network){
        object raw;
        if(!state.TryGetValue("health",out raw)||!(raw is System.Collections.IList))return "";
        foreach(var item in (System.Collections.IList)raw){
            var row=item as Dictionary<string,object>;
            if(Field(row,"network_id")!=network)continue;
            var verdict=Field(row,"consequence");
            var issues=new List<string>();
            if(row.TryGetValue("checks",out raw)&&raw is System.Collections.IList){
                foreach(var check in (System.Collections.IList)raw){
                    var c=check as Dictionary<string,object>;
                    string name=System.Text.RegularExpressions.Regex.Replace(Field(c,"name"),@"[\p{Cc}\p{Cf}]"," ").Trim();
                    if(name.Length==0)continue;
                    string reason=name+(Field(c,"outcome")=="unknown"?" (no result)":" (failed)");
                    long end;
                    if(long.TryParse(Field(c,"grace_until"),out end)&&end>0&&end<253402300799L)
                        reason+=" · grace ends "+DateTimeOffset.FromUnixTimeSeconds(end).LocalDateTime.ToString("g");
                    issues.Add(reason);
                    if(issues.Count==8)break;
                }
            }
            string label=verdict=="quarantine"?"Quarantined":verdict=="block_network"?"Access blocked":
                verdict=="remediation"?"Remediation only":issues.Count==0 && Field(row,"status")=="healthy"?
                "Healthy":"Health warning";
            return label+(issues.Count==0?"":" · "+String.Join(", ",issues));
        }
        return "";
    }

    internal static string BestLatency(System.Collections.IList peers){
        long best=long.MaxValue;
        if(peers!=null)foreach(var peer in peers){
            long us;
            if(long.TryParse(Field(peer as Dictionary<string,object>,"direct_rtt_us"),out us) && us>=0)
                best=Math.Min(best,us);
        }
        return best==long.MaxValue?"":Math.Ceiling(best/1000.0).ToString(System.Globalization.CultureInfo.InvariantCulture);
    }
    // What the client window shows about each peer: its name, how it is
    // connected, the round trip and why it is on the relay. Never addresses.
    internal static string PeerRows(System.Collections.IList peers){
        var rows=new List<string[]>();
        if(peers!=null)foreach(var item in peers){
            var peer=item as Dictionary<string,object>;
            string name=System.Text.RegularExpressions.Regex.Replace(Field(peer,"name"),@"[\p{Cc}\p{Cf}]"," ").Trim();
            if(name.Length==0)continue;
            bool direct=Field(peer,"path").StartsWith("direct",StringComparison.Ordinal);
            long us,age;
            string ms=direct&&long.TryParse(Field(peer,"direct_rtt_us"),out us)&&us>=0?
                Math.Ceiling(us/1000.0).ToString(System.Globalization.CultureInfo.InvariantCulture):"";
            // Sessions renew every two minutes while a peer answers.
            bool answers=long.TryParse(Field(peer,"handshake_age_secs"),out age)&&age>=0&&age<180;
            rows.Add(new[]{name,direct?"direct":answers?"relay":"none",ms,direct?"":Field(peer,"relay_reason")});
            if(rows.Count==500)break;
        }
        return new JavaScriptSerializer().Serialize(rows);
    }
    internal static bool Ready(string current,string received,bool applied){
        return current!="" && current==received && applied;
    }
    // A JSON number only. Text, fractions and other values count as missing.
    static long Whole(Dictionary<string,object> data,string key,long max){
        object raw;
        if(data==null || !data.TryGetValue(key,out raw) || !(raw is int || raw is long))return -1;
        long n=Convert.ToInt64(raw);
        return n>=0 && n<=max?n:-1;
    }
    static string Word(Dictionary<string,object> data,string key,string pattern){
        object raw;
        string text=data!=null && data.TryGetValue(key,out raw)?raw as string:null;
        return text!=null && text.Length<=253 && System.Text.RegularExpressions.Regex.IsMatch(text,pattern)?text:"";
    }
    const long LastDate=253402300799L;
    // The last label starts with a letter, so an IP address is no name.
    const string HostName=@"\A(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*[A-Za-z](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\z";
    // How this computer reaches the controller, for the client window. Any
    // user can read it, so the controller's own address stays here. Without
    // a fresh status nothing may look connected.
    internal static Dictionary<string,string> ControlView(Dictionary<string,object> state,bool fresh,long now){
        Func<long,string> number=delegate(long n){
            return n>0?n.ToString(System.Globalization.CultureInfo.InvariantCulture):"";
        };
        var view=new Dictionary<string,string>{{"policy_until",number(PolicyEnd(state))}};
        object raw;
        var control=state!=null && state.TryGetValue("control",out raw)?raw as Dictionary<string,object>:null;
        if(control==null)return view;
        bool connected=fresh && control.TryGetValue("connected",out raw) && raw is bool && (bool)raw;
        const string code=@"\A[a-z_]{1,32}\z";
        long us=connected?Whole(control,"rtt_us",3600000000L):-1;
        view["control_connected"]=connected?"1":"";
        view["control_path"]=fresh?Word(control,"path",code):"";
        view["control_gateway"]=fresh?Word(control,"gateway",HostName).ToLowerInvariant():"";
        view["control_rtt"]=us<0?"":us<1000?"<1":number((us+999)/1000);
        // A time ahead of the clock says nothing.
        view["control_since"]=connected?number(Whole(control,"since",now+60)):"";
        view["control_checked"]=number(Whole(control,"answered_at",now+60));
        view["control_direct_checked"]=fresh?number(Whole(control,"direct_checked_at",now+60)):"";
        view["control_reason"]=fresh?Word(control,"fallback",code):"";
        var proof=connected && control.TryGetValue("recovery",out raw)?raw as Dictionary<string,object>:null;
        long needed=Whole(proof,"needed",255),passed=Whole(proof,"passed",needed);
        view["control_recovery"]=needed>0 && passed>=0?passed+"/"+needed:"";
        return view;
    }
    // Access ends with the signed policy, or earlier if this device was only
    // let in until then.
    static long PolicyEnd(Dictionary<string,object> state){
        long map=Whole(state,"map_expires_at",LastDate),access=Whole(state,"access_until",LastDate);
        return map>0 && access>0?Math.Min(map,access):map;
    }
    // Reconnects and policy updates normally take less than this.
    const double Grace=10;
    // What the signed policy still allows while the controller is silent.
    // zt-node enforces it: from the expiry on no traffic flows.
    internal static string Standing(Dictionary<string,object> state,long now,double silent){
        string mesh=Field(state,"state");
        long until=Whole(state,"map_expires_at",LastDate);
        if(mesh=="map_expired" || mesh=="up" && until>0 && until<=now)return "Policy expired";
        return mesh=="up" && until>now && silent>=Grace?"Working offline":"";
    }
    internal static string PolicyNotice(string standing,long until,bool answers=false){
        return standing==""?"The controller cannot be reached and no valid policy is stored. ZenTrust keeps trying.":
            standing=="Policy expired"?answers?
            "The last signed policy has expired and no newer one was accepted. Access is paused. Check the date and time of this computer.":
            "The last signed policy has expired. Access is paused until the controller is reached. ZenTrust keeps trying.":
            "The controller cannot be reached. Allowed devices stay reachable under the last signed policy until "+
            DateTimeOffset.FromUnixTimeSeconds(until).LocalDateTime.ToString("g")+". ZenTrust keeps trying.";
    }
    // What an earlier zt-node wrote says nothing about the present one.
    DateTime launched=DateTime.MinValue;
    readonly Stopwatch silent=new Stopwatch();
    string silentOn="",keptRoutes="";
    // Seconds since the controller was last heard. A new uplink starts anew.
    double Silent(bool heard){
        if(heard || silentOn!=session || !silent.IsRunning)silent.Restart();
        silentOn=session;
        return silent.Elapsed.TotalSeconds;
    }
    void SyncDns(string plan,string target="",string routes="") {
        if(plan==lastDns && appliedSession==target && appliedRoutes==routes &&
            (target=="" || DateTime.UtcNow<recheck))return;
        if(plan==failedDns && DateTime.UtcNow<retryDns)return;
        bool waitingForRoutes=false;
        try{
            var start=new ProcessStartInfo(Path.Combine(Environment.SystemDirectory,@"WindowsPowerShell\v1.0\powershell.exe"),
                "-NoProfile -NonInteractive -Command \""+DnsCommand+"\""){
                WorkingDirectory=bin,UseShellExecute=false,CreateNoWindow=true};
            start.EnvironmentVariables["ZT_DNS_PLAN"]=plan;
            start.EnvironmentVariables["ZT_CONNECT_ROUTES"]=routes;
            using(var ps=Process.Start(start)){
                if(!ps.WaitForExit(8000)){ps.Kill();throw new System.TimeoutException();}
                waitingForRoutes=ps.ExitCode==2;
                if(ps.ExitCode!=0)throw new InvalidOperationException();
            }
            lastDns=plan;appliedSession=target;appliedRoutes=routes;failedDns=null;
            recheck=DateTime.UtcNow.AddMinutes(2);
            retryDns=DateTime.MinValue;
            Put("DnsStatus",plan=="{}"?"System DNS":"Split DNS active");
        }catch(Exception){
            lastDns=null;failedDns=plan;
            retryDns=DateTime.UtcNow.AddSeconds(waitingForRoutes?1:5);
            if(waitingForRoutes){Put("DnsStatus","Waiting for Windows routes");return;}
            Put("DnsStatus","Could not apply split DNS. Check Windows DNS policy.");
        }
    }
    static void Publish(bool running,ConnectService service=null){
        string plan="{}",target="",routes="",policy="";
        var path=Profile(active);
        string network=Enrolled(path)?Network(path):"";
        string result=network==""?"Ready to join":"Connecting";
        var profiles=Profiles();
        string ids=String.Join(",",profiles.Keys);
        var view=new Dictionary<string,string>{
            {"version",BuildInfo.Version},{"network",network},{"notice",notice},
            {"profiles",ids},{"profile_names",ProfileNames(profiles,ids)},{"time",DateTimeOffset.UtcNow.ToUnixTimeSeconds().ToString()}
        };
        if(network!=""){
            try {
                var enrol=Read(Path.Combine(path,"enrolment.json"));
                var link=Read(Path.Combine(path,"Gateway","link.json"));
                view["device"]=Field(enrol,"device_id");
                view["host"]=new Uri(Field(link,"url")).Host;
                view["address"]=Field(enrol,"overlay_ip");
                string routeFile=Path.Combine(path,"Gateway","connection.txt");
                var route=(File.Exists(routeFile)?File.ReadAllText(routeFile):"").Trim().Split(' ');
                string mode=route[route.Length-1];
                view["route"]=mode=="direct"?"Direct TLS":mode=="nat"?"Encrypted NAT tunnel":"";
                view["last"]=route[0];
                var file=Path.Combine(path,"status.json");
                var state=Read(file);
                var written=File.GetLastWriteTimeUtc(file);
                bool fresh=running && written>DateTime.UtcNow.AddSeconds(-12) && (service==null || written>=service.launched);
                long now=DateTimeOffset.UtcNow.ToUnixTimeSeconds();
                foreach(var item in ControlView(state,fresh,now))view[item.Key]=item.Value;
                if(view.ContainsKey("control_path")){
                    // An older tray shows these two until it is replaced.
                    string way=view["control_connected"]==""?"":view["control_path"];
                    view["route"]=way=="lan"||way=="wan"||way=="enrolled"?"Direct TLS":way=="gateway"?"Through a gateway":"";
                    if(view["control_since"]!="")
                        view["last"]=DateTimeOffset.FromUnixTimeSeconds(Int64.Parse(view["control_since"])).UtcDateTime.ToString("o");
                }
                var nets=state["networks"] as Dictionary<string,object>;
                var adapters=state["adapters"] as Dictionary<string,object>;
                if(nets!=null && nets.ContainsKey(network))view["name"]=Field(nets,network);
                if(adapters!=null && adapters.ContainsKey(network)){
                    var addr=adapters[network] as System.Collections.IList;
                    if(addr!=null&&addr.Count>0)view["address"]=addr[0].ToString();
                }
                var peers=state["peers"] as System.Collections.IList;
                if(peers!=null)view["peers"]=peers.Count.ToString();
                view["latency"]=BestLatency(peers);
                view["paths"]=PeerRows(peers);
                long relay;
                if(long.TryParse(Field(state,"relay_rtt_us"),out relay)&&relay>=0)
                    view["relay"]=Math.Ceiling(relay/1000.0).ToString(System.Globalization.CultureInfo.InvariantCulture);
                if(fresh){
                    object proof;
                    if(state.TryGetValue("verification",out proof)&&proof is Dictionary<string,object> &&
                       Convert.ToInt64(state["map_expires_at"])>DateTimeOffset.UtcNow.ToUnixTimeSeconds()){
                        var v=(Dictionary<string,object>)proof;
                        foreach(string k in new[]{"state","code","portal","until","code_until","method"})view["mfa_"+k]=Field(v,k);
                    }
                    if(Field(state,"state")=="up" && nets!=null && nets.ContainsKey(network)){
                        bool valid=Convert.ToInt64(state["map_expires_at"])>DateTimeOffset.UtcNow.ToUnixTimeSeconds();
                        result="Syncing";
                        if(valid && phase=="" && service!=null){
                            try {
                                view["health"]=HealthSummary(state,network);
                                plan=DnsPlan(state,network);
                                string received=Field(state,"connect_session");
                                object desired;
                                if(service.session!="" && service.session==received &&
                                    state.TryGetValue("connect_routes",out desired) && desired is System.Collections.IList){
                                    target=received;
                                    object byInterface;
                                    routes=new JavaScriptSerializer().Serialize(desired);
                                    if(state.TryGetValue("interface_routes",out byInterface)){
                                        var bindings=byInterface as Dictionary<string,object>;
                                        if(bindings==null||adapters==null||!adapters.ContainsKey(network)||bindings.Count!=adapters.Count)
                                            throw new InvalidDataException();
                                        var wanted=new HashSet<string>();
                                        foreach(object p in (System.Collections.IList)desired)wanted.Add(p.ToString());
                                        var readback=new Dictionary<string,object>();
                                        foreach(var nic in adapters){
                                            if(!Valid(nic.Key))throw new InvalidDataException();
                                            string alias="zt-"+nic.Key.Substring(0,12);
                                            var address=nic.Value as System.Collections.IList;
                                            object assigned;
                                            if(address==null||address.Count!=2||!bindings.TryGetValue(alias,out assigned)||!(assigned is System.Collections.IList))
                                                throw new InvalidDataException();
                                            foreach(object prefix in (System.Collections.IList)assigned)
                                                if(!wanted.Remove(prefix.ToString()))throw new InvalidDataException();
                                            readback.Add(alias,new {ip=address[0].ToString(),prefixes=assigned});
                                        }
                                        if(wanted.Count!=0)throw new InvalidDataException();
                                        routes=new JavaScriptSerializer().Serialize(readback);
                                    }
                                    view["routes"]=((System.Collections.IList)desired).Count.ToString();
                                    view["dns"]=new JavaScriptSerializer().Deserialize<Dictionary<string,string>>(plan).Count.ToString();
                                    service.keptRoutes="";
                                    if(Ready(service.session,received,service.appliedSession==received &&
                                        service.appliedRoutes==routes && service.lastDns==plan)){
                                        result="Connected";
                                        service.keptRoutes=view["routes"];
                                    }
                                }
                            }catch(InvalidDataException){view["notice"]="DNS or network route configuration incomplete.";}
                        }
                    }else if(Field(state,"state")=="access_ended"){
                        result=view.ContainsKey("mfa_state")&&view["mfa_state"]=="unassigned"?"Account required":
                            view.ContainsKey("mfa_state")&&Array.IndexOf(new[]{"required","expired","revoked"},view["mfa_state"])>=0?"Verify identity":"Access ended";
                    }else if(Field(state,"state")=="pending_approval" || Field(state,"state")=="up"){
                        result="Awaiting approval";
                    }else result="Syncing";
                    if(service!=null){
                        // A controller that answers may still be sending the policy.
                        bool answers=view.ContainsKey("control_connected")&&view["control_connected"]!="" ||
                            service.session!="" && service.session==Field(state,"connect_session");
                        double quiet=service.Silent(answers);
                        string standing=result=="Syncing"?Standing(state,now,quiet):"";
                        if(standing!="")result=standing;
                        if(standing=="Policy expired")service.keptRoutes="";
                        if(standing!="" || quiet>=Grace && view.ContainsKey("control_connected") && Field(state,"state")=="waiting_for_map")
                            policy=PolicyNotice(standing,PolicyEnd(state),answers);
                        if(standing=="Working offline"){
                            // Verified on the last session, and still in force.
                            if(service.keptRoutes!="")view["routes"]=service.keptRoutes;
                            if(service.lastDns==plan)
                                view["dns"]=new JavaScriptSerializer().Deserialize<Dictionary<string,string>>(plan).Count.ToString();
                        }
                    }
                }
            }catch(Exception){
                if(running)result="Syncing";
            }
        }
        if(running && service!=null){
            if(service.session=="")result="Reconnecting";
            else if(result=="Connecting")result="Syncing";
        }
        if(service!=null){
            if(service.paused){result="Disconnected";view["notice"]="";}
            if(result=="Connected" && phase==""){
                if(service.timedSession!=target || !service.connectedFor.IsRunning)service.connectedFor.Restart();
                service.timedSession=target;
                view["duration"]=((long)service.connectedFor.Elapsed.TotalSeconds).ToString();
            }else service.connectedFor.Reset();
        }
        if(result=="Syncing"||result=="Working offline"||result=="Policy expired")
            view["notice"]=policy!=""?policy:"Checking the latest network settings and applying DNS and routes…";
        view["status"]=phase!=""?phase:result;
        Put("View",new JavaScriptSerializer().Serialize(view));
        // Publish Syncing before any blocking Windows operation. The next
        // pass reads status again in case a newer map arrived during apply.
        if(service!=null && (target!="" || plan!=service.lastDns))
            service.SyncDns(plan,target,routes);
    }
    static void Progress(string label,string text){
        phase=label;notice=text;Publish(false);
    }
    void Join(string network,int port){
        Progress("Discovering network","Looking up the network ID at zentryc.com…");
        var path=Profile(network);
        var gateway=Path.Combine(path,"Gateway");
        Directory.CreateDirectory(gateway);
        var serializer=new JavaScriptSerializer {MaxJsonLength=4096};
        var req=(HttpWebRequest)WebRequest.Create(Cloud+"/join");
        req.Method="POST";req.AllowAutoRedirect=false;req.Proxy=null;
        req.ContentType="application/json";req.Timeout=12000;req.ReadWriteTimeout=12000;
        byte[] body=utf.GetBytes(serializer.Serialize(new {network=network,version=BuildInfo.Version}));
        using(var stream=req.GetRequestStream())stream.Write(body,0,body.Length);
        Dictionary<string,string> cfg;
        using(var res=req.GetResponse())
        using(var stream=new StreamReader(res.GetResponseStream(),utf)){
            char[] buf=new char[4097];int n=stream.ReadBlock(buf,0,buf.Length);
            if(n>=buf.Length)throw new InvalidDataException();
            cfg=serializer.Deserialize<Dictionary<string,string>>(new string(buf,0,n));
        }
        if(cfg["network"]!=network || !System.Text.RegularExpressions.Regex.IsMatch(cfg["pin"],@"\Asha256/[A-Za-z0-9+/]{43}=\z")
           || !System.Text.RegularExpressions.Regex.IsMatch(cfg["id"],@"\A[a-f0-9]{32}\z") || cfg["key"].Length!=64)
            throw new InvalidDataException();
        byte[] key=new byte[32];
        for(int i=0;i<32;i++)key[i]=Convert.ToByte(cfg["key"].Substring(i*2,2),16);
        File.WriteAllBytes(Path.Combine(gateway,"link.bin"),ProtectedData.Protect(key,null,DataProtectionScope.LocalMachine));
        File.Delete(Path.Combine(gateway,"epoch"));
        File.Delete(Path.Combine(gateway,"regions.json"));
        File.WriteAllText(Path.Combine(gateway,"link.json"),serializer.Serialize(new {
            id=cfg["id"],network=network,url=Cloud,direct="",listen=port.ToString(),pin=cfg["pin"],
            regional=cfg.ContainsKey("regions") ? cfg["regions"] : "",
            controller=cfg.ContainsKey("controller") ? cfg["controller"] : ""
        }),utf);
        Progress("Verifying controller","Checking the controller certificate and sending the request…");
        Process bridge=Launch("ZenTrust.AgentLink.exe",Arguments(network));
        try {
            if(bridge.WaitForExit(1100)||stop.WaitOne(0))throw new IOException();
            var start=new ProcessStartInfo(Path.Combine(bin,"zt-node.exe"),
                "--state-dir \""+path+"\" connect --bridge-port "+port+" --bridge-pin "+cfg["pin"]){
                UseShellExecute=false,CreateNoWindow=true,WorkingDirectory=bin,RedirectStandardInput=true};
            using(var child=Process.Start(start)){
                child.StandardInput.WriteLine(network);child.StandardInput.Close();
                for(int i=0;!child.WaitForExit(250);i++){
                    if(i>150||stop.WaitOne(0)){child.Kill();throw new System.TimeoutException();}
                }
                if(child.ExitCode!=0||!Enrolled(path))throw new IOException();
            }
        } finally {Close(bridge);}
    }
    bool SelectNetwork(string network){
        if(!Valid(network))return false;
        try {
            string next;
            if(Profiles().TryGetValue(network,out next)){
                if(next==active){notice="This network is already selected.";return false;}
                Progress("Switching network","Verifying the saved connection…");
                using(var check=Launch("ZenTrust.AgentLink.exe",Arguments(next)+" check")){
                    if(!check.WaitForExit(15000)){check.Kill();throw new IOException();}
                    if(check.ExitCode!=0)throw new IOException();
                }
            }else{
                var path=Profile(active);
                int port=41844;
                if(Enrolled(path)&&Field(Read(Path.Combine(path,"Gateway","link.json")),"listen")=="41844")port=41845;
                Join(network,port);
                next=network;
            }
            Put("ActiveProfile",next);
            active=next;notice="";
            return true;
        }catch(WebException){
            notice="Network unavailable. Check the ID and ask the owner to enable discovery under Enrollment.";
        }catch(Exception){
            notice="Could not verify the controller. Check internet access, discovery and the trial status.";
        }finally{phase="";}
        return false;
    }
    static bool PendingRestart(){
        using(var key=Registry.LocalMachine.OpenSubKey(ConnectUpdates.RestartKey,true)){
            if(key==null||key.GetValue("Version")==null)return false;
            long due;
            if(Int64.TryParse(key.GetValue("Due","").ToString(),out due)){
                long now=DateTimeOffset.UtcNow.ToUnixTimeSeconds();
                if(now>=due){
                    key.DeleteValue("Due",false);
                    // Never catch up an old schedule after sleep or downtime.
                    if(now-due<60){
                        using(var task=Process.Start(new ProcessStartInfo(Path.Combine(Environment.SystemDirectory,"shutdown.exe"),
                            "/r /t 0 /d p:4:2"){UseShellExecute=false,CreateNoWindow=true})){
                            task.WaitForExit(5000);
                        }
                    }
                }
            }
            return true;
        }
    }
    static string PortalRequest(string path){
        var file=Path.Combine(path,"portal-update.request");
        if(!File.Exists(file))return "";
        var request=Read(file);
        File.Delete(file);
        Guid id;
        long age=DateTimeOffset.UtcNow.ToUnixTimeSeconds()-Convert.ToInt64(request["at"]);
        return age>=0&&age<=120&&Guid.TryParse(Field(request,"request"),out id)?id.ToString():"";
    }
    static void Report(string path,string id,string status){
        if(id=="")return;
        File.WriteAllText(Path.Combine(path,"portal-update.status"),
            new JavaScriptSerializer().Serialize(new {type="portal_result",request=id,status=status}),utf);
    }
    internal static string UpdateFailure(Exception error){
        // Do not expose URLs, station IDs, paths or raw exception messages.
        while(error.InnerException!=null && !(error is WebException))error=error.InnerException;
        var web=error as WebException;
        if(web!=null){
            var response=web.Response as HttpWebResponse;
            if(response!=null && (response.StatusCode==HttpStatusCode.Forbidden || response.StatusCode==HttpStatusCode.Unauthorized))
                return "Update access denied. Ask the administrator to check rollout access.";
            if(web.Status==WebExceptionStatus.TrustFailure || web.Status==WebExceptionStatus.SecureChannelFailure)
                return "TLS check failed. Check the clock and trusted certificates.";
            if(web.Status==WebExceptionStatus.NameResolutionFailure)
                return "Update server name unavailable. Check DNS.";
        }
        if(error is InvalidDataException || error is CryptographicException || error is FormatException)
            return "Update verification failed. Check the clock and signed release.";
        if(error is UnauthorizedAccessException)
            return "Update files inaccessible. Check service permissions.";
        if(error is System.TimeoutException || web!=null && web.Status==WebExceptionStatus.Timeout)
            return "Update timed out. Check connectivity and retry.";
        if(error is IOException || web!=null)
            return "Cannot fetch update. Check the source and network access.";
        return "Update failed. Contact support with the client version.";
    }
    void UpdateLoop(){
        DateTime next=DateTime.UtcNow.AddSeconds(18);
        string previous=active;
        while(!stop.WaitOne(2000)){
            string portal="",path="";
            try {
                if(phase!="")continue;
                path=Profile(active);
                portal=PortalRequest(path);
                if(PendingRestart()){Report(path,portal,"restart_pending");continue;}
                if(previous!=active){previous=active;next=DateTime.UtcNow.AddSeconds(18);Put("Offer","");}
                string request=Get("UpdateRequest");
                bool automatic=Get("Automatic")!="0";
                bool scheduled=automatic && (request=="automatic" || (request=="" && DateTime.UtcNow>=next));
                if(portal==""&&request==""&&!scheduled)continue;
                if(portal=="")Put("UpdateRequest","");
                Put("Offer","");
                next=DateTime.UtcNow.AddHours(6);
                string preference=Get("UpdateSource"),mode=preference;
                if(portal!=""){
                    if(preference=="controller"){
                        Report(path,portal,"restricted");
                        Put("UpdateStatus","Internet updates disabled by local policy.");
                        continue;
                    }
                    Report(path,portal,"checking");
                    mode="internet";
                    scheduled=automatic;
                }
                if(!Enrolled(path)){Put("UpdateStatus","Join a network to check for updates.");continue;}
                ConnectUpdates.CleanPackages(path);
                Put("UpdateStatus","Checking signed release…");
                Put("Checked",DateTime.UtcNow.ToString("o"));
                var updater=new ConnectUpdates(path);
                bool apply=scheduled||(portal==""&&request=="install");
                var offer=updater.Check(mode);
                var offered=offer.Version;
                if(path!=Profile(active)||preference!=Get("UpdateSource")){Report(path,portal,"restricted");continue;}
                if(offered<=Version.Parse(BuildInfo.Version)){
                    Report(path,portal,"current");
                    Put("UpdateStatus","Up to date via "+(offer.Source=="controller"?"controller":"zentryc.com"));continue;
                }
                if(!apply||scheduled&&Get("Automatic")=="0"){
                    Report(path,portal,"available");
                    Put("Offer",offered.ToString());
                    Put("UpdateStatus","Version "+offered+" is available.");continue;
                }
                Put("UpdateStatus","Downloading "+offered+"…");
                string job=updater.Stage(offer);
                if(stop.WaitOne(0))return;
                updating=true;
                if(path!=Profile(active)||phase!=""||preference!=Get("UpdateSource")||scheduled&&Get("Automatic")=="0"){
                    Report(path,portal,"restricted");continue;
                }
                Report(path,portal,"installing");
                Put("UpdateStatus","Installing "+offered+"…");
                using(var installer=ConnectUpdates.Apply(job)){
                    while(!installer.WaitForExit(1000))if(stop.WaitOne(0))return;
                    if(installer.ExitCode!=0){Report(path,portal,"failed");next=DateTime.UtcNow.AddMinutes(30);}
                }
            }catch(Exception error){
                try{Report(path,portal,"failed");}catch(Exception){}
                Put("UpdateStatus",UpdateFailure(error));
                next=DateTime.UtcNow.AddMinutes(30);
            }finally{updating=false;}
        }
    }
    void RunAgent(){
        ServicePointManager.SecurityProtocol=SecurityProtocolType.Tls12;
        SecureProfile();
        SyncDns("{}");
        active=Get("ActiveProfile");
        if(!Valid(active)||!Enrolled(Profile(active)))active="";
        Put("UpdateStatus","Ready to check");Put("Offer","");
        string previousView=Get("View");
        new Thread(UpdateLoop){IsBackground=true}.Start();
        while(!stop.WaitOne(0)){
            Process link=null,node=null;
            try{
                string path=Profile(active);
                paused=Get("Paused")=="1";
                if(!paused && Enrolled(path)){
                    link=Launch("ZenTrust.AgentLink.exe",Arguments(active));
                    if(stop.WaitOne(850)||link.HasExited)continue;
                    uplink=null;session="";keptRoutes="";
                    string selected=Network(path);
                    string primary=Valid(selected) && Get("MembershipProfile")==selected ? " --primary-network "+selected : "";
                    launched=DateTime.UtcNow;
                    node=Launch("zt-node.exe","--state-dir \""+path+"\" --control-socket \\\\.\\pipe\\zt-connect up --tun-name ztp4 --port 41746 --port-mapping off --no-dns --no-auto-update"+primary);
                }
                while(!stop.WaitOne(0)){
                    bool running=node!=null&&!node.HasExited&&!link.HasExited;
                    if(running)CheckUplink(node);
                    Publish(running,this);
                    if(previousView!=""){
                        string previous=previousView;
                        previousView="";
                        new Thread(delegate(){
                            TrayUpgrade.Refresh(previous,EventLog);
                        }){IsBackground=true}.Start();
                    }
                    var action=Get("ConnectionRequest");
                    if(action!=""&&!updating){
                        Put("ConnectionRequest","");
                        if(action=="disconnect" || action=="reconnect"){
                            Put("Paused",action=="disconnect"?"1":"0");
                            notice="";
                            break;
                        }
                    }
                    var request=Get("NetworkRequest");
                    if(request!=""&&!updating&&!paused){
                        Put("NetworkRequest","");
                        if(SelectNetwork(request))break;
                        Publish(running,this);
                    }
                    if(node!=null&&!running)break;
                    if(stop.WaitOne(running?350:1100))break;
                }
            }catch(Exception e){
                EventLog.WriteEntry("Profile unavailable: "+e.GetType().Name,EventLogEntryType.Warning);
            }finally{Close(node);Close(link);SyncDns("{}");stop.WaitOne(900);}
        }
    }
    protected override void OnStart(string[] args) {
        worker=new Thread(RunAgent){IsBackground=true};
        worker.Start();
    }
    protected override void OnStop() {
        stop.Set();
        if(worker!=null)worker.Join(12000);
    }
    protected override void OnShutdown(){OnStop();}
    public static int Main(string[] args) {
        if(args.Length==1&&args[0]=="--install")return ConnectUpdates.Install();
        ServiceBase.Run(new ConnectService {ServiceName="ZenTrustConnect",CanShutdown=true,CanHandlePowerEvent=true});
        return 0;
    }
}
