using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text.RegularExpressions;
using System.Threading;
using System.Web.Script.Serialization;
using System.Windows.Forms;
using Microsoft.Win32;

[assembly: AssemblyVersion(BuildInfo.Version)]

sealed partial class ConnectClient : Form {
    const string Key=@"SOFTWARE\ZenTrust\Connect";
    static readonly Color ink=Color.FromArgb(22,42,67), muted=Color.FromArgb(81,101,125),
        blue=Color.FromArgb(0,104,222),green=Color.FromArgb(0,123,92),
        line=Color.FromArgb(219,229,241),canvas=Color.FromArgb(244,248,253);
    readonly NotifyIcon tray=new NotifyIcon();
    readonly ComboBox network=new ComboBox();
    readonly Label state=new Label(),active=new Label(),activeId=new Label(),networkTitle=new Label(),
        ip=new Label(),path=new Label(),peers=new Label(),
        note=new Label(),updates=new Label(),lamp=new Label(),checkedAt=new Label();
    readonly CheckBox automatic=new CheckBox();
    readonly ComboBox source=new ComboBox{DropDownStyle=ComboBoxStyle.DropDownList,AccessibleName="Update source"};
    const string AccessEnded="This device's access ended. Renew it in the ZenTrust console under My devices, or ask the owner.";
    static readonly string[] sources={"auto","controller","internet"};
    bool prompted;
    readonly Button join=new Button(),check=new Button();
    readonly Button settingsButton=new Button();
    readonly Card welcome,overview;
    readonly TextBox firstId=new TextBox();
    readonly Button firstJoin=new Button();
    readonly Label firstNote=new Label();
    sealed class SettingsDialog:Form{
        public Func<bool> RestoreEdit;
        protected override bool ProcessCmdKey(ref Message msg,Keys keyData){
            if(keyData==Keys.Escape && RestoreEdit!=null && RestoreEdit())return true;
            return base.ProcessCmdKey(ref msg,keyData);
        }
    }
    readonly SettingsDialog settingsWindow=new SettingsDialog();
    readonly Label footer=new Label();
    readonly System.Windows.Forms.Timer timer=new System.Windows.Forms.Timer{Interval=500};
    Dictionary<string,string> view=new Dictionary<string,string>();
    string saved="",shownNetwork="",last="",localNote="";
    DateTime until=DateTime.MinValue;
    bool quit,refreshing;
    static bool replaced,reopen;
    static int modalDepth;
    bool submitting,canJoin;
    static string Read(string name){
        using(var key=Registry.LocalMachine.OpenSubKey(Key))return key==null?"":key.GetValue(name,"").ToString();
    }
    static bool Valid(string id){return Regex.IsMatch(id,@"\A[a-f0-9]{16}\z");}
    static bool Admin(){return new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator);}
    static int Command(string[] args){
        if(!Admin())return 5;
        using(var key=Registry.LocalMachine.OpenSubKey(Key,true)){
            if(key==null)return 3;
            if(args.Length==2 && args[0]=="--join" && Valid(args[1].ToLowerInvariant()))
                key.SetValue("NetworkRequest",args[1].ToLowerInvariant());
            else if(args.Length==1 && (args[0]=="--disconnect"||args[0]=="--reconnect"))
                key.SetValue("ConnectionRequest",args[0].Substring(2));
            else if(args.Length==2 && args[0]=="--automatic" && (args[1]=="on"||args[1]=="off")){
                key.SetValue("Automatic",args[1]=="on"?"1":"0");
                if(args[1]=="on")key.SetValue("UpdateRequest","automatic");
            }else if(args.Length==2&&args[0]=="--source"&&Array.IndexOf(sources,args[1])>=0){
                key.SetValue("UpdateSource",args[1]);
                key.SetValue("Offer","");
                key.SetValue("UpdateRequest","check");
            }else if(args.Length==2&&args[0]=="--restart"){
                using(var pending=key.OpenSubKey("PendingRestart",true)){
                    if(pending==null||pending.GetValue("Version")==null)return 3;
                    if(args[1]=="cancel")pending.DeleteValue("Due",false);
                    else if(args[1]=="now")pending.SetValue("Due",DateTimeOffset.UtcNow.ToUnixTimeSeconds().ToString());
                    else{
                        long due,now=DateTimeOffset.UtcNow.ToUnixTimeSeconds();
                        if(!long.TryParse(args[1],out due)||due<=now||due>now+7*86400)return 2;
                        pending.SetValue("Due",due.ToString());
                    }
                }
            }else if(args.Length==1 && (args[0]=="--check"||args[0]=="--apply"))
                key.SetValue("UpdateRequest",args[0]=="--check"?"check":"install");
            else return 2;
        }
        return 0;
    }
    async void Submit(string command){
        try{
            submitting=true;
            disconnect.Enabled=reconnect.Enabled=join.Enabled=firstJoin.Enabled=check.Enabled=automatic.Enabled=false;
            int result;
            if(Admin())result=Command(command.Split(' '));
            else result=await System.Threading.Tasks.Task.Run(delegate{
                using(var task=Process.Start(new ProcessStartInfo(Application.ExecutablePath,command){
                    Verb="runas",UseShellExecute=true})){
                    task.WaitForExit();return task.ExitCode;
                }
            });
            if(result!=0)throw new InvalidOperationException();
            if(command.StartsWith("--join")){
                RestoreNetwork();
                Inform("Request sent to the Windows service.",2);
            }
        }catch(Exception){Inform("No change made. Check the service and administrator permission.",6);}
        finally{submitting=false;RefreshState();}
    }
    void Inform(string text,int seconds){localNote=text;until=DateTime.UtcNow.AddSeconds(seconds);note.Text=text;}
    string Value(string key,string fallback=""){
        string s;return view.TryGetValue(key,out s)&&!String.IsNullOrEmpty(s)?s:fallback;
    }
    static Font Face(float size,bool bold=false){return new Font("Segoe UI",size,bold?FontStyle.Bold:FontStyle.Regular,GraphicsUnit.Pixel);}
    static void TextAt(Control p,Label label,string text,int x,int y,int w,int h,float size,Color color,bool bold=false){
        label.Bounds=new Rectangle(x,y,w,h);label.Text=text;label.Font=Face(size,bold);
        label.UseMnemonic=false;label.AutoEllipsis=true;label.TextAlign=ContentAlignment.MiddleLeft;
        label.ForeColor=color;label.BackColor=Color.Transparent;p.Controls.Add(label);
    }
    static void Caption(Control p,string text,int x,int y,int w,int h,float size,Color color,bool bold=false){
        TextAt(p,new Label(),text,x,y,w,h,size,color,bold);
    }
    static void ActionAt(Control p,Button b,string label,int x,int y,int w,int h,bool primary){
        b.Text=label;b.Bounds=new Rectangle(x,y,w,h);b.FlatStyle=FlatStyle.Flat;
        b.FlatAppearance.BorderSize=primary?0:1;b.FlatAppearance.BorderColor=line;
        b.BackColor=primary?blue:Color.White;b.ForeColor=primary?Color.White:blue;
        b.Font=Face(14,true);b.Cursor=Cursors.Hand;p.Controls.Add(b);
    }
    sealed class Card:Panel{
        public Card(){DoubleBuffered=true;BackColor=Color.White;}
        protected override void OnPaint(PaintEventArgs e){
            base.OnPaint(e);
            int r=16,w=Width-1,h=Height-1;
            using(var outline=new GraphicsPath())using(var fill=new SolidBrush(canvas))using(var pen=new Pen(line)){
                outline.AddArc(0,0,r,r,180,90);outline.AddArc(w-r,0,r,r,270,90);
                outline.AddArc(w-r,h-r,r,r,0,90);outline.AddArc(0,h-r,r,r,90,90);outline.CloseFigure();
                e.Graphics.SmoothingMode=SmoothingMode.AntiAlias;
                using(var region=new Region(ClientRectangle)){
                    region.Exclude(outline);e.Graphics.FillRegion(fill,region);
                }
                e.Graphics.DrawPath(pen,outline);
            }
        }
    }
    Card Section(int top,int height){
        var p=new Card{Bounds=new Rectangle(22,top,550,height)};
        Controls.Add(p);return p;
    }
    void ShowStatus(){
        Show();WindowState=FormWindowState.Normal;Activate();RefreshState();
        if(welcome.Visible && !settingsWindow.Visible)firstId.Focus();
    }
    static string LocalTime(string stamp){
        DateTimeOffset when;
        return DateTimeOffset.TryParse(stamp,out when)?when.LocalDateTime.ToString("g"):"—";
    }
    void RestoreNetwork(){
        network.Text=Value("network");
        network.SelectAll();
    }
    void UpdateNetworkAction(){
        firstJoin.Enabled=canJoin&&!submitting&&firstId.Text.Trim()!="";
        string current=Value("network"),target=network.Text.Trim();
        bool same=String.Equals(current,target,StringComparison.OrdinalIgnoreCase);
        if(current=="")networkTitle.Text="Network ID";
        else if(!same)networkTitle.Text="Switch to network ID";
        else networkTitle.Text=statusCode=="Connected"?"Current network ID":"Selected network ID";
        join.Enabled=canJoin&&!submitting&&!same&&target!="";
    }
    void RefreshNetwork(){
        // Follow service changes only while the picker still shows the last
        // active ID. An empty field can also be an edit in progress.
        string current=Value("network"),profiles=Value("profiles");
        string raw=Value("profile_names","{}");
        if(namesRaw!=raw){
            names=new JavaScriptSerializer().Deserialize<Dictionary<string,string>>(raw)??new Dictionary<string,string>();
            namesRaw=raw;network.Invalidate();
        }
        if(!network.DroppedDown && (profiles!=saved || current!=shownNetwork)){
            string previous=network.Text;
            bool follow=String.Equals(previous,shownNetwork,StringComparison.OrdinalIgnoreCase);
            int start=network.SelectionStart,length=network.SelectionLength;
            if(profiles!=saved){
                network.Items.Clear();
                network.Items.AddRange(profiles.Split(new[]{','},StringSplitOptions.RemoveEmptyEntries));
                saved=profiles;
            }
            shownNetwork=current;
            if(follow)RestoreNetwork();
            else{
                network.Text=previous;
                network.Select(start,length);
            }
        }
        UpdateNetworkAction();
    }
    void Join(Control input){
        string id=input.Text.Trim().ToLowerInvariant();
        if(!Valid(id)){Inform("Enter exactly 16 characters using 0–9 and A–F.",5);firstNote.Text=note.Text;input.Focus();return;}
        if(Value("network")==id){Inform("This network is already selected.",4);return;}
        if(Value("network")!="" && MessageBox.Show(settingsWindow,
            "Switch to "+id+"?\n\nYour current connection will pause after verification. You can return using the saved ID list. New devices may need approval.",
            "Switch network",MessageBoxButtons.YesNo,MessageBoxIcon.Question,MessageBoxDefaultButton.Button2)!=DialogResult.Yes)return;
        Submit("--join "+id);
    }
    static string Restart(out long due){
        due=0;
        using(var key=Registry.LocalMachine.OpenSubKey(Key+@"\PendingRestart")){
            if(key==null)return "";
            Int64.TryParse(key.GetValue("Due","").ToString(),out due);
            return key.GetValue("Version","").ToString();
        }
    }
    void PlanRestart(){
        long due;
        string version=Restart(out due);
        if(version=="")return;
        if(due>0){
            if(MessageBox.Show("Cancel the scheduled Windows restart?","ZenTrust Connect",
                MessageBoxButtons.YesNo,MessageBoxIcon.Question,MessageBoxDefaultButton.Button2)==DialogResult.Yes)
                Submit("--restart cancel");
            return;
        }
        using(var dialog=new Form{Text="Finish updating ZenTrust Connect",Font=Face(14),ClientSize=new Size(435,200),
            FormBorderStyle=FormBorderStyle.FixedDialog,StartPosition=FormStartPosition.CenterScreen,
            MaximizeBox=false,MinimizeBox=false,Icon=Icon,AutoScaleMode=AutoScaleMode.Dpi}){
            Caption(dialog,"Version "+version+" needs a Windows restart. Save your work before the time you choose.",20,12,395,60,15,ink);
            var picker=new DateTimePicker{Format=DateTimePickerFormat.Custom,CustomFormat="ddd, dd MMM yyyy  HH:mm",
                Value=DateTime.Now.AddHours(1),Bounds=new Rectangle(22,80,388,32),AccessibleName="Local restart time"};
            dialog.Controls.Add(picker);
            var nowButton=new Button();
            ActionAt(dialog,nowButton,"Restart now",15,138,122,40,false);
            nowButton.Click+=delegate{
                if(MessageBox.Show(dialog,"Restart Windows now? Save your work first.","ZenTrust Connect",
                    MessageBoxButtons.YesNo,MessageBoxIcon.Warning,MessageBoxDefaultButton.Button2)==DialogResult.Yes)
                    dialog.DialogResult=DialogResult.Yes;
            };
            var later=new Button();var schedule=new Button();
            ActionAt(dialog,later,"Later",143,138,79,40,false);
            ActionAt(dialog,schedule,"Schedule restart",230,138,180,40,true);
            later.DialogResult=DialogResult.Cancel;dialog.CancelButton=later;
            schedule.Click+=delegate{
                var date=picker.Value.AddSeconds(-picker.Value.Second);
                if(date<DateTime.Now.AddMinutes(1)||date>DateTime.Now.AddDays(7)||TimeZoneInfo.Local.IsInvalidTime(date)||TimeZoneInfo.Local.IsAmbiguousTime(date)){
                    MessageBox.Show(dialog,"Choose a valid time between one minute and seven days from now.");return;
                }
                due=new DateTimeOffset(date).ToUnixTimeSeconds();dialog.DialogResult=DialogResult.OK;
            };
            var choice=dialog.ShowDialog();
            if(choice==DialogResult.OK)Submit("--restart "+due);
            else if(choice==DialogResult.Yes)Submit("--restart now");
        }
    }
    readonly Button verifyDevice=new Button();
    readonly Label verificationTitle=new Label(),verificationDetail=new Label();
    string lastFactorNotice="";
    void UpdateVerification(bool live){
        string state=live?Value("mfa_state"):"";
        bool visible=state!="";long end;long.TryParse(Value("mfa_until"),out end);
        long now=DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        bool verified=state=="verified" && end>now;
        bool linked=state!="unassigned";
        bool soon=verified&&end-now<=1800;
        verificationTitle.Text=!visible?"Device security":!linked?"Waiting for an account":verified?soon?"Verification expires soon":"Identity verified":state=="optional"?"Optional verification":state=="revoked"?"Session revoked":"Verification required";
        verificationTitle.ForeColor=!visible?ink:verified&&!soon?green:Color.FromArgb(161,91,10);
        verificationDetail.Text=!live?"Waiting for the service":!visible?"No verification request":!linked?"Ask the owner to link your account.":verified?"Valid until "+DateTimeOffset.FromUnixTimeSeconds(end).LocalDateTime.ToString("g"):state=="optional"?"Verify to use protected resources.":"Sign in to restore network access.";
        long codeEnd;long.TryParse(Value("mfa_code_until"),out codeEnd);
        verifyDevice.Enabled=visible&&linked&&codeEnd>now&&Regex.IsMatch(Value("mfa_code"),"^[0-9A-F]{16}$");
        string kind=soon?"expiring":visible&&linked&&!verified&&state!="optional"?"required":"";
        string key=Value("network")+kind+end;
        if(kind!="" && key!=lastFactorNotice){
            lastFactorNotice=key;
            tray.ShowBalloonTip(5500,"ZenTrust · "+verificationTitle.Text,"Open status and choose Verify now. "+verificationDetail.Text,ToolTipIcon.Warning);
        }
    }
    void OpenVerification(){
        string code=Value("mfa_code"),url=Value("mfa_portal");
        long end;if(!verifyDevice.Enabled||!long.TryParse(Value("mfa_code_until"),out end)||end<=DateTimeOffset.UtcNow.ToUnixTimeSeconds())return;
        Uri target;bool valid=Uri.TryCreate(url,UriKind.Absolute,out target)&&target.Scheme==Uri.UriSchemeHttps&&target.UserInfo==""&&target.AbsolutePath=="/request-access"&&target.Query=="?verify=device"&&target.Fragment==""&&!url.Contains("\\");
        string origin=valid?target.GetLeftPart(UriPartial.Authority):"your controller";
        string display=code.Substring(0,4)+"  "+code.Substring(4,4)+"  "+code.Substring(8,4)+"  "+code.Substring(12,4);
        using(var f=new Form()){
            f.Text="Verify this computer";f.StartPosition=FormStartPosition.CenterParent;f.BackColor=Color.White;
            f.FormBorderStyle=FormBorderStyle.FixedDialog;f.MaximizeBox=false;f.MinimizeBox=false;f.Font=Face(14);f.ClientSize=new Size(512,330);
            Caption(f,"Verify this computer",24,16,464,36,21,ink,true);
            Caption(f,"Sign in at "+origin+". Confirm the address before entering this device code under Request access.",24,57,464,65,14,muted);
            var label=new Label();TextAt(f,label,display,24,124,464,48,24,blue,true);
            Caption(f,"Valid until "+DateTimeOffset.FromUnixTimeSeconds(end).LocalDateTime.ToString("T")+". Only use the code on this computer. Never give it to someone else.",24,175,464,62,13,muted);
            var copy=new Button();ActionAt(f,copy,"Copy code",24,254,116,40,false);
            var open=new Button();ActionAt(f,open,"Open browser",150,254,178,40,true);
            var done=new Button();ActionAt(f,done,"Done",344,254,144,40,false);
            copy.Click+=delegate{if(end>DateTimeOffset.UtcNow.ToUnixTimeSeconds()){Clipboard.SetText(code);copy.Text="Copied";}};
            open.Enabled=valid;
            open.Click+=delegate{
                try{Process.Start(new ProcessStartInfo(target.AbsoluteUri){UseShellExecute=true});}
                catch(Exception){MessageBox.Show(f,"Open the controller in your browser and select Request access.");}
            };
            done.DialogResult=DialogResult.OK;f.CancelButton=done;
            using(var tick=new System.Windows.Forms.Timer{Interval=1000}){
                tick.Tick+=delegate{if(end<=DateTimeOffset.UtcNow.ToUnixTimeSeconds()||code!=Value("mfa_code"))f.Close();};
                tick.Start();modalDepth++;try{f.ShowDialog(this);}finally{modalDepth--;}
            }
        }
    }
    void RefreshState(){
        refreshing=true;
        try{
            var raw=Read("View");
            view=raw==""?new Dictionary<string,string>():new JavaScriptSerializer().Deserialize<Dictionary<string,string>>(raw);
            long time;
            bool live=long.TryParse(Value("time"),out time)&&DateTimeOffset.UtcNow.ToUnixTimeSeconds()-time<18;
            // Let a pending confirmation or administrator prompt finish first.
            // The UI must report the version it actually loaded.
            Version newer;
            if(timer.Enabled && live && !quit && !submitting && modalDepth==0 &&
                Version.TryParse(Value("version"),out newer) && newer>Version.Parse(BuildInfo.Version) &&
                AssemblyName.GetAssemblyName(Application.ExecutablePath).Version.ToString(3)==newer.ToString()){
                reopen=Visible;replaced=true;quit=true;timer.Stop();
                Application.ExitThread();
                return;
            }
            string status=live?Value("status","Connecting"):"Service offline";
            bool connected=status=="Connected",enrolled=Value("network")!="";
            bool busy=status=="Discovering network"||status=="Switching network"||status=="Verifying controller";
            lamp.ForeColor=connected?green:(busy||status=="Syncing")?blue:Color.FromArgb(195,124,15);
            statusCode=status;
            // Without the controller the last signed policy still applies.
            bool usable=connected||Offline;
            string health=usable?Value("health"):"";
            bool warning=health!=""&&health!="Healthy"&&(connected||!health.StartsWith("Health warning"));
            state.Text=warning?health.Split('·')[0].Trim():status;
            if(warning)lamp.ForeColor=state.Text=="Health warning"?Color.DarkOrange:Color.IndianRed;
            string name=Value("name");
            active.Text=enrolled?Value("name","Selected network"):"Open Settings to enter your network ID.";
            activeId.Text=enrolled?Value("name","Network")+"   ·   "+Value("network"):"Join a network";
            ip.Text=usable?Value("address","—"):"—";
            ShowPath(live);
            viewPeers.Enabled=usable;
            FillPeers(usable);
            peers.Text=!usable?"—":Value("paths")==""?Value("peers","0"):peerCount;
            string tip="ZenTrust Connect · "+state.Text;
            if(usable&&enrolled){
                // NotifyIcon on .NET Framework is limited to 63 characters.
                string label=name!=""&&name.Length+tip.Length+3<=63?name:Value("network");
                tip="ZenTrust Connect · "+label+" · "+state.Text;
            }
            tray.Text=tip;
            if(last!=status){
                last=status;
                if(!Visible&&status=="Awaiting approval")tray.ShowBalloonTip(3500,"ZenTrust Connect","Ask the owner to approve the device and network membership.",ToolTipIcon.Info);
                if(!Visible&&status=="Access ended")tray.ShowBalloonTip(3500,"ZenTrust Connect",AccessEnded,ToolTipIcon.Warning);
            }
            bool paused=status=="Disconnected";
            bool ready=live&&!busy&&!submitting&&Read("ConnectionRequest")=="";
            disconnect.Visible=enrolled;
            disconnect.Enabled=ready&&enrolled&&!paused;
            reconnect.Text=enrolled?"Reconnect":"Join network";
            reconnect.Enabled=ready;
            join.Text=enrolled?"Switch network":"Join network";
            bool queued=Read("NetworkRequest")!="";
            canJoin=ready&&!paused&&!queued;
            RefreshNetwork();
            // Only an enrolled profile in the service view completes setup.
            // A queued request or a discovery failure is still on the join screen.
            overview.Visible=enrolled;
            if(enrolled && welcome.Visible){
                until=DateTime.MinValue;
                if(settingsWindow.Visible)settingsWindow.DialogResult=DialogResult.OK;
            }
            welcome.Visible=!enrolled;
            if(enrolled && firstId.Text!="")firstId.Clear();
            firstId.ReadOnly=submitting||busy||queued;
            string help=enrolled?"Choose a saved network or enter a new ID. Esc restores the current ID.":"Find this ID in Networks. Ask the owner to enable discovery.";
            if(status=="Awaiting approval")help="Ask the owner to approve the device and network membership.";
            if(status=="Access ended")help=AccessEnded;
            if(!live)help="Waiting for the ZenTrust Connect service. Check Windows Services.";
            if(paused)help="Reconnect to resume access or switch networks.";
            note.Text=DateTime.UtcNow<until?localNote:Value("notice",help);
            firstNote.Text=!live?help:submitting?"Waiting for administrator permission…":
                queued?"Sending your request…":busy?Value("notice",status+"…"):
                DateTime.UtcNow<until?localNote:Value("notice","Your network owner may need to approve this device.");
            automatic.Checked=Read("Automatic")!="0";automatic.Enabled=live&&!submitting;
            if(!source.DroppedDown)source.SelectedIndex=Math.Max(0,Array.IndexOf(sources,Read("UpdateSource")));
            string dnsStatus=Read("DnsStatus");
            if(dnsStatus.StartsWith("Could not apply"))note.Text=dnsStatus;
            footer.Text=enrolled && (DateTime.UtcNow<until || !live || status=="Awaiting approval" || status=="Access ended" ||
                Value("notice")!=""&&!(warning&&Offline) || dnsStatus.StartsWith("Could not apply"))?
                note.Text:warning?health:"Closing this window keeps the service running.";
            UpdateVerification(live&&enrolled&&!paused);
            footer.AutoEllipsis=true;
            footer.UseMnemonic=false;
            hints.SetToolTip(footer,health);
            ShowMetrics(connected,dnsStatus);
            string result=Read("UpdateStatus");
            updates.Text=result==""?"Signed updates require an active profile.":result;
            RecordEvent(state.Text,updates.Text);
            checkedAt.Text="Last check   "+LocalTime(Read("Checked"));
            check.Text=Read("Offer")==""?"Check now":"Install update";
            source.Enabled=live&&!busy&&!submitting&&!result.StartsWith("Checking")&&!result.StartsWith("Installing")&&!result.StartsWith("Downloading");
            check.Enabled=source.Enabled&&enrolled;
            long due;
            if(Restart(out due)!=""){
                check.Enabled=live&&!submitting;
                check.Text=due>0?"Cancel restart":"Plan restart";
                updates.Text=due>0?"Windows restart scheduled for "+DateTimeOffset.FromUnixTimeSeconds(due).LocalDateTime.ToString("g"):"Restart Windows to finish the update.";
                if(!prompted&&due==0&&live&&timer.Enabled){
                    prompted=true;
                    tray.ShowBalloonTip(4000,Text,updates.Text,ToolTipIcon.Info);
                    PlanRestart();
                }
            }
        }catch(Exception){state.Text=firstNote.Text="Waiting for service";disconnect.Enabled=reconnect.Enabled=canJoin=firstJoin.Enabled=join.Enabled=check.Enabled=false;}
        finally{refreshing=false;}
    }
    public ConnectClient(){
        SuspendLayout();
        AutoScaleDimensions=new SizeF(96,96);AutoScaleMode=AutoScaleMode.Dpi;
        Text="ZenTrust Connect";StartPosition=FormStartPosition.CenterScreen;
        FormBorderStyle=FormBorderStyle.FixedSingle;MaximizeBox=false;BackColor=canvas;
        ClientSize=new Size(594,490);Font=Face(14);AutoScroll=true;
        Icon=Icon.ExtractAssociatedIcon(Application.ExecutablePath);
        var logo=new PictureBox{Image=new Icon(Icon,40,40).ToBitmap(),SizeMode=PictureBoxSizeMode.Zoom,Bounds=new Rectangle(24,17,40,40)};
        Controls.Add(logo);
        Caption(this,"ZenTrust Connect",74,17,285,40,22,ink,true);
        Caption(this,"v"+BuildInfo.Version,363,19,91,36,14,muted);
        ActionAt(this,settingsButton,"Settings",459,19,112,36,false);
        settingsButton.Click+=delegate{OpenSettings();};
        welcome=Section(66,282);
        Caption(welcome,"Join your network",22,14,500,36,22,ink,true);
        Caption(welcome,"Enter the 16-character ID from your network administrator.",22,51,510,28,15,muted);
        Caption(welcome,"Network ID",22,88,220,25,14,ink,true);
        firstId.Bounds=new Rectangle(24,122,320,34);
        firstId.Font=new Font("Consolas",21,FontStyle.Regular,GraphicsUnit.Pixel);
        firstId.AccessibleName="Network ID";firstId.MaxLength=64;
        welcome.Controls.Add(firstId);
        ActionAt(welcome,firstJoin,"Join network",361,119,165,38,true);
        firstJoin.Click+=delegate{Join(firstId);};
        firstId.TextChanged+=delegate{UpdateNetworkAction();};
        firstId.KeyDown+=delegate(object sender,KeyEventArgs e){
            if(e.KeyCode==Keys.Enter){e.SuppressKeyPress=true;if(firstJoin.Enabled)Join(firstId);}
        };
        firstJoin.EnabledChanged+=delegate{firstJoin.BackColor=firstJoin.Enabled?blue:line;};
        TextAt(welcome,firstNote,"",22,169,504,54,14,muted);
        overview=Section(66,282);
        TextAt(overview,lamp,"●",18,8,27,36,21,green);
        TextAt(overview,state,"Checking status",46,6,258,38,21,ink,true);
        ActionAt(overview,disconnect,"Disconnect",306,10,108,32,false);
        ActionAt(overview,reconnect,"Reconnect",420,10,112,32,false);
        disconnect.Click+=delegate{
            if(MessageBox.Show(this,"Disconnect this computer until you reconnect? Private routes and split DNS will be removed. Other network connections may still carry traffic.",
                "Disconnect",MessageBoxButtons.YesNo,MessageBoxIcon.Question,MessageBoxDefaultButton.Button2)==DialogResult.Yes)Submit("--disconnect");
        };
        reconnect.Click+=delegate{if(Value("network")=="")OpenSettings();else Submit("--reconnect");};
        TextAt(overview,active,"",19,45,512,28,17,ink,true);
        overview.Controls.Add(new Panel{BackColor=line,Bounds=new Rectangle(20,80,510,1)});
        BuildPath(overview,85);
        overview.Controls.Add(new Panel{BackColor=line,Bounds=new Rectangle(20,158,510,1)});
        Caption(overview,"Virtual IP",19,163,136,19,13,muted);
        TextAt(overview,ip,"—",19,184,136,27,15,ink,true);
        ActionAt(overview,copyIp,"Copy IP",156,182,88,29,false);
        copyIp.Click+=delegate{CopyValue(ip.Text);};
        Caption(overview,"Devices",261,163,70,19,13,muted);
        TextAt(overview,deviceNote,"",332,163,200,19,13,muted);deviceNote.TextAlign=ContentAlignment.MiddleRight;
        TextAt(overview,peers,"—",261,184,208,27,15,ink,true);
        ActionAt(overview,viewPeers,"View",471,182,61,29,false);
        viewPeers.AccessibleName="View peers";
        viewPeers.Click+=delegate{ShowPeers();};
        overview.Controls.Add(new Panel{BackColor=line,Bounds=new Rectangle(20,220,510,1)});
        Caption(overview,"Duration",19,225,119,20,13,muted);
        Caption(overview,"Device latency",146,225,128,20,13,muted);
        Caption(overview,"DNS",285,225,120,20,13,muted);
        Caption(overview,"Routes",414,225,119,20,13,muted);
        TextAt(overview,duration,"—",19,246,119,27,15,ink,true);
        TextAt(overview,latency,"—",146,246,128,27,15,ink,true);
        TextAt(overview,dns,"—",285,246,120,27,15,ink,true);
        TextAt(overview,routes,"—",414,246,119,27,15,ink,true);
        settingsWindow.SuspendLayout();
        settingsWindow.AutoScaleDimensions=new SizeF(96,96);
        settingsWindow.AutoScaleMode=AutoScaleMode.Dpi;
        settingsWindow.ClientSize=new Size(594,436);
        var access=new Card{Bounds=new Rectangle(22,18,550,184)};
        settingsWindow.Controls.Add(access);
        TextAt(access,activeId,"",19,10,415,30,15,ink,true);
        ActionAt(access,copyId,"Copy ID",440,10,91,30,false);
        copyId.Click+=delegate{CopyValue(Value("network"));};
        TextAt(access,networkTitle,"Network ID",20,51,270,28,15,ink,true);
        Caption(access,"16 hexadecimal characters",326,51,210,27,13,muted);
        network.Bounds=new Rectangle(22,89,321,34);network.Font=new Font("Consolas",19,FontStyle.Regular,GraphicsUnit.Pixel);
        network.AccessibleName="Network ID";network.DropDownStyle=ComboBoxStyle.DropDown;
        network.DrawMode=DrawMode.OwnerDrawFixed;
        network.ItemHeight=28;network.DropDownWidth=445;network.DrawItem+=DrawProfile;
        network.MaxLength=64;network.IntegralHeight=false;network.DropDownHeight=160;access.Controls.Add(network);
        ActionAt(access,join,"Join network",358,86,169,38,true);join.Click+=delegate{Join(network);};

        network.TextChanged+=delegate{if(!refreshing)UpdateNetworkAction();};
        network.KeyDown+=delegate(object sender,KeyEventArgs e){if(e.KeyCode==Keys.Enter){e.SuppressKeyPress=true;if(join.Enabled)Join(network);}};
        settingsWindow.RestoreEdit=delegate{
            if(!network.ContainsFocus || network.DroppedDown || network.Text==Value("network"))return false;
            RestoreNetwork();return true;
        };
        TextAt(access,note,"",20,127,510,46,14,muted);
        settingsWindow.Text="ZenTrust Connect settings";
        settingsWindow.StartPosition=FormStartPosition.CenterParent;
        settingsWindow.FormBorderStyle=FormBorderStyle.FixedDialog;
        settingsWindow.MaximizeBox=settingsWindow.MinimizeBox=settingsWindow.ShowInTaskbar=false;
        settingsWindow.Icon=Icon;settingsWindow.BackColor=canvas;settingsWindow.Font=Font;
        var settings=new Card{Bounds=new Rectangle(22,214,550,155)};
        settingsWindow.Controls.Add(settings);
        Caption(settings,"Software updates",20,6,300,27,17,ink,true);
        TextAt(settings,updates,"",20,32,339,43,14,muted);
        ActionAt(settings,check,"Check now",363,17,164,38,false);
        check.Click+=delegate{
            long due;if(Restart(out due)!=""){PlanRestart();return;}
            if(Read("Offer")=="")Submit("--check");
            else if(MessageBox.Show(settingsWindow,"Install the signed update and reconnect?","Update ZenTrust Connect",MessageBoxButtons.YesNo)==DialogResult.Yes)Submit("--apply");
        };
        automatic.Text="Automatic updates";automatic.Font=Face(14,true);automatic.ForeColor=ink;
        automatic.Bounds=new Rectangle(22,74,222,32);settings.Controls.Add(automatic);
        automatic.CheckedChanged+=delegate{if(!refreshing)Submit("--automatic "+(automatic.Checked?"on":"off"));};
        TextAt(settings,checkedAt,"",252,73,285,33,13,muted);
        Caption(settings,"Update source",20,110,165,31,14,ink,true);
        source.Items.AddRange(new[]{"Controller and zentryc.com","Controller only","zentryc.com only"});
        source.Bounds=new Rectangle(202,111,324,34);settings.Controls.Add(source);
        source.SelectionChangeCommitted+=delegate{Submit("--source "+sources[source.SelectedIndex]);};
        Caption(settingsWindow,"Installed version   "+BuildInfo.Version,24,381,355,34,14,muted);
        var done=new Button();ActionAt(settingsWindow,done,"Done",455,380,115,36,true);
        done.DialogResult=DialogResult.Cancel;settingsWindow.CancelButton=done;
        settingsWindow.ResumeLayout(true);
        BuildPeers();
        var identityCard=Section(356,68);
        TextAt(identityCard,verificationTitle,"Device security",19,6,365,27,16,ink,true);
        TextAt(identityCard,verificationDetail,"Waiting for status",19,33,365,25,13,muted);
        ActionAt(identityCard,verifyDevice,"Verify now",391,15,140,38,true);
        verifyDevice.Click+=delegate{OpenVerification();};
        TextAt(this,footer,"",24,429,368,56,13,muted);
        var details=new Button();ActionAt(this,details,"Diagnostics and logs",405,440,167,34,false);
        details.Click+=delegate{Diagnostics();};
        var menu=new ContextMenuStrip();
        menu.Items.Add("Open status",null,delegate{ShowStatus();});
        menu.Items.Add("Verify identity",null,delegate{ShowStatus();RefreshState();OpenVerification();});
        menu.Items.Add("Change network",null,delegate{ShowStatus();OpenSettings();});
        menu.Items.Add("Peers",null,delegate{ShowStatus();ShowPeers();});
        menu.Items.Add("Connection details",null,delegate{ShowStatus();Diagnostics();});
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add("Exit tray",null,delegate{quit=true;Application.Exit();});
        tray.Icon=Icon;tray.ContextMenuStrip=menu;tray.Text=Text;tray.Visible=true;
        join.EnabledChanged+=delegate{join.BackColor=join.Enabled?blue:line;join.Cursor=join.Enabled?Cursors.Hand:Cursors.Default;};
        hints.SetToolTip(latency,"Lowest measured direct round trip to another device. Relayed devices have no direct sample.");
        hints.SetToolTip(routes,"Client routes verified in Windows. This does not test a destination.");
        tray.MouseClick+=delegate(object sender,MouseEventArgs e){if(e.Button==MouseButtons.Left)ShowStatus();};
        FormClosing+=delegate(object sender,FormClosingEventArgs e){
            if(!quit&&e.CloseReason==CloseReason.UserClosing){e.Cancel=true;Hide();}
        };
        Resize+=delegate{if(WindowState==FormWindowState.Minimized)Hide();};
        settingsWindow.Shown+=delegate{network.Focus();network.SelectAll();};
        ResumeLayout(true);
        RefreshState();
        timer.Tick+=delegate{RefreshState();};timer.Start();
    }
    void OpenSettings(){
        if(settingsWindow.Visible){settingsWindow.Activate();return;}
        RefreshState();
        settingsWindow.ActiveControl=network;
        settingsWindow.ShowDialog(this);
    }
    // A small screen at a high scale scrolls the window instead of cutting it.
    protected override void OnLoad(EventArgs e){
        base.OnLoad(e);
        int over=Height-Screen.FromControl(this).WorkingArea.Height;
        if(over<=0)return;
        ClientSize=new Size(ClientSize.Width+SystemInformation.VerticalScrollBarWidth,ClientSize.Height-over);
        CenterToScreen();
    }
    protected override void Dispose(bool disposing){
        if(disposing){timer.Dispose();hints.Dispose();settingsWindow.Dispose();peersWindow.Dispose();tray.Visible=false;tray.Dispose();}
        base.Dispose(disposing);
    }
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode)]
    static extern int RegisterApplicationRestart(string commandLine,int flags);
    delegate bool WindowCallback(IntPtr window,IntPtr state);
    [DllImport("user32.dll")]
    static extern bool EnumWindows(WindowCallback callback,IntPtr state);
    [DllImport("user32.dll")]
    static extern int GetWindowThreadProcessId(IntPtr window,out int pid);
    [DllImport("user32.dll",CharSet=CharSet.Unicode)]
    static extern int GetClassName(IntPtr window,System.Text.StringBuilder name,int size);
    [DllImport("user32.dll",CharSet=CharSet.Unicode)]
    static extern int GetWindowText(IntPtr window,System.Text.StringBuilder text,int size);
    [DllImport("user32.dll")]
    static extern bool IsWindowVisible(IntPtr window);
    [DllImport("user32.dll")]
    static extern bool IsWindowEnabled(IntPtr window);
    [DllImport("user32.dll")]
    static extern bool PostThreadMessage(int thread,int message,IntPtr w,IntPtr l);

    // Compatibility with old builds whose Close button just hides the form.
    // Only exit the original UI loop in our own session. Recheck the process
    // identity after waiting for dialogs, and never force-kill a busy app.
    static bool TakeOver(string[] args,out bool hidden){
        hidden=true;
        int pid;long started;
        if(!int.TryParse(args[1],out pid)||!long.TryParse(args[2],out started))return false;
        using(var self=Process.GetCurrentProcess())
        using(var old=Process.GetProcessById(pid)){
            if(old.Id==self.Id || self.SessionId!=old.SessionId || old.StartTime.ToFileTimeUtc()!=started ||
                !String.Equals(old.MainModule.FileName,Application.ExecutablePath,StringComparison.OrdinalIgnoreCase))return false;
            while(!old.WaitForExit(500)){
                var view=new JavaScriptSerializer().Deserialize<Dictionary<string,string>>(Read("View"));
                string version;
                if(view==null || !view.TryGetValue("version",out version) || version!=BuildInfo.Version ||
                    AssemblyName.GetAssemblyName(Application.ExecutablePath).Version.ToString(3)!=version)return false;
                int thread=0;
                bool visible=false,busy=false;
                EnumWindows(delegate(IntPtr window,IntPtr unused){
                    int owner;
                    int tid=GetWindowThreadProcessId(window,out owner);
                    if(owner!=pid)return true;
                    var name=new System.Text.StringBuilder(128);
                    GetClassName(window,name,name.Capacity);
                    if(name.ToString().StartsWith("WindowsForms10.Window.",StringComparison.Ordinal)){
                        // NotifyIcon has an invisible window even when the form
                        // has never been shown.
                        thread=tid;
                        if(IsWindowVisible(window)){
                            GetWindowText(window,name,name.Capacity);
                            if(name.ToString()=="ZenTrust Connect" && IsWindowEnabled(window))visible=true;
                            else busy=true;
                        }
                    }else if(IsWindowVisible(window))busy=true;
                    return true;
                },IntPtr.Zero);
                if(busy)continue;
                const int WM_QUIT=0x0012;
                if(thread==0 || old.HasExited || !PostThreadMessage(thread,WM_QUIT,IntPtr.Zero,IntPtr.Zero))return false;
                hidden=!visible;
                return old.WaitForExit(10000);
            }
        }
        return false;
    }
    [STAThread] public static int Main(string[] args){
        try{
            bool hidden=args.Length==1&&args[0]=="--tray";
            if(args.Length==3 && args[0]=="--refresh-tray"){
                if(!TakeOver(args,out hidden))return 0;
            }else if(args.Length!=0&&!hidden)return Command(args);
            Application.EnableVisualStyles();Application.SetCompatibleTextRenderingDefault(false);
            Application.EnterThreadModal+=delegate{modalDepth++;};
            Application.LeaveThreadModal+=delegate{modalDepth--;};
            bool first;
            using(var signal=new EventWaitHandle(false,EventResetMode.AutoReset,@"Local\ZenTrust.Connect.Status",out first)){
                if(!first){if(!hidden)signal.Set();return 0;}
                RegisterApplicationRestart("--tray",0);
                using(var ui=new ConnectClient()){
                    ui.timer.Tick+=delegate{if(signal.WaitOne(0))ui.ShowStatus();};
                    if(!hidden||ui.Value("network")=="")ui.ShowStatus();
                    var ctx=new ApplicationContext();
                    ui.FormClosed+=delegate{ctx.ExitThread();};
                    Application.Run(ctx);
                }
            }
            if(replaced)Process.Start(new ProcessStartInfo(Application.ExecutablePath,reopen?"":"--tray"){UseShellExecute=false});
            return 0;
        }catch(Exception){return 1;}
    }
}
