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

sealed class ConnectClient : Form {
    const string Key=@"SOFTWARE\ZenTrust\Connect";
    static readonly Color ink=Color.FromArgb(22,42,67), muted=Color.FromArgb(81,101,125),
        blue=Color.FromArgb(0,104,222),green=Color.FromArgb(0,123,92),
        line=Color.FromArgb(219,229,241),canvas=Color.FromArgb(244,248,253);
    readonly NotifyIcon tray=new NotifyIcon();
    readonly ComboBox network=new ComboBox();
    readonly Label state=new Label(),active=new Label(),ip=new Label(),path=new Label(),peers=new Label(),
        note=new Label(),updates=new Label(),lamp=new Label(),checkedAt=new Label();
    readonly CheckBox automatic=new CheckBox();
    readonly ComboBox source=new ComboBox{DropDownStyle=ComboBoxStyle.DropDownList,AccessibleName="Update source"};
    static readonly string[] sources={"auto","controller","internet"};
    bool prompted;
    readonly Button join=new Button(),check=new Button();
    readonly System.Windows.Forms.Timer timer=new System.Windows.Forms.Timer{Interval=500};
    Dictionary<string,string> view=new Dictionary<string,string>();
    string saved="",last="",localNote="";
    DateTime until=DateTime.MinValue;
    bool quit,refreshing;
    static bool replaced,reopen;
    static int modalDepth;
    bool submitting;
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
            join.Enabled=check.Enabled=automatic.Enabled=false;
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
                network.Text="";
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
    }
    void Details(){
        var info="Computer     "+Environment.MachineName+"\nNetwork ID     "+Value("network","None")+
            "\nDevice ID     "+Value("device","Pending")+"\nVirtual address     "+Value("address","Pending")+
            "\nDiscovery service     "+Value("host","zentryc.com")+"\nAgent connection     "+Value("route","Pending")+
            "\nLast tunnel session     "+LocalTime(Value("last"))+"\nClient version     "+BuildInfo.Version;
        MessageBox.Show(this,info,"Connection details",MessageBoxButtons.OK,MessageBoxIcon.Information);
    }
    static string LocalTime(string stamp){
        DateTimeOffset when;
        return DateTimeOffset.TryParse(stamp,out when)?when.LocalDateTime.ToString("g"):"—";
    }
    void Join(){
        string id=network.Text.Trim().ToLowerInvariant();
        if(!Valid(id)){Inform("Enter exactly 16 characters using 0–9 and A–F.",5);network.Focus();return;}
        if(Value("network")==id){Inform("This network is already selected.",4);return;}
        if(Value("network")!="" && MessageBox.Show(this,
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
            state.Text=status;
            active.Text=enrolled?Value("name","Network")+"   ·   "+Value("network"):"Connect using the ID from your network administrator.";
            ip.Text=connected?Value("address","—"):"—";path.Text=connected?Value("route","Connecting"):"—";
            peers.Text=connected?Value("peers","0"):"—";
            tray.Text="ZenTrust Connect · "+status;
            if(last!=status){
                last=status;
                if(!Visible&&status=="Awaiting approval")tray.ShowBalloonTip(3500,"ZenTrust Connect","Ask the administrator to approve your device and membership.",ToolTipIcon.Info);
            }
            if(saved!=Value("profiles")&&!network.DroppedDown){
                saved=Value("profiles");string original=network.Text;
                network.Items.Clear();network.Items.AddRange(saved.Split(new[]{','},StringSplitOptions.RemoveEmptyEntries));network.Text=original;
            }
            join.Text=enrolled?"Switch network":"Join network";
            join.Enabled=live&&!busy;
            string help=enrolled?"Enter a new ID or choose a saved network to switch.":"Find this ID in Networks. Ask the owner to enable discovery.";
            if(status=="Awaiting approval")help="Ask the owner to approve the device and network membership.";
            if(!live)help="Waiting for the ZenTrust Connect service. Check Windows Services.";
            note.Text=DateTime.UtcNow<until?localNote:Value("notice",help);
            automatic.Checked=Read("Automatic")!="0";automatic.Enabled=live;
            if(!source.DroppedDown)source.SelectedIndex=Math.Max(0,Array.IndexOf(sources,Read("UpdateSource")));
            string dnsStatus=Read("DnsStatus");
            if(dnsStatus.StartsWith("Could not apply"))note.Text=dnsStatus;
            string result=Read("UpdateStatus");
            updates.Text=result==""?"Signed updates require an active profile.":result;
            checkedAt.Text="Last check   "+LocalTime(Read("Checked"));
            check.Text=Read("Offer")==""?"Check now":"Install update";
            source.Enabled=live&&!busy&&!result.StartsWith("Checking")&&!result.StartsWith("Installing")&&!result.StartsWith("Downloading");
            check.Enabled=source.Enabled&&enrolled;
            long due;
            if(Restart(out due)!=""){
                check.Enabled=live;
                check.Text=due>0?"Cancel restart":"Plan restart";
                updates.Text=due>0?"Windows restart scheduled for "+DateTimeOffset.FromUnixTimeSeconds(due).LocalDateTime.ToString("g"):"Restart Windows to finish the update.";
                if(!prompted&&due==0&&live&&timer.Enabled){
                    prompted=true;
                    tray.ShowBalloonTip(4000,Text,updates.Text,ToolTipIcon.Info);
                    PlanRestart();
                }
            }
        }catch(Exception){state.Text="Waiting for service";join.Enabled=check.Enabled=false;}
        finally{refreshing=false;}
    }
    public ConnectClient(){
        SuspendLayout();
        AutoScaleDimensions=new SizeF(96,96);AutoScaleMode=AutoScaleMode.Dpi;
        Text="ZenTrust Connect";StartPosition=FormStartPosition.CenterScreen;
        FormBorderStyle=FormBorderStyle.FixedSingle;MaximizeBox=false;BackColor=canvas;
        ClientSize=new Size(594,672);Font=Face(14);AutoScroll=true;
        Icon=Icon.ExtractAssociatedIcon(Application.ExecutablePath);
        var logo=new PictureBox{Image=new Icon(Icon,40,40).ToBitmap(),SizeMode=PictureBoxSizeMode.Zoom,Bounds=new Rectangle(24,17,40,40)};
        Controls.Add(logo);
        Caption(this,"ZenTrust Connect",74,17,350,40,22,ink,true);
        Caption(this,"v"+BuildInfo.Version,494,20,78,33,14,muted);
        var overview=Section(73,174);
        TextAt(overview,lamp,"●",20,15,28,38,22,green);
        TextAt(overview,state,"Checking status",49,13,348,40,24,ink,true);
        TextAt(overview,active,"",22,53,505,27,14,muted);
        var details=new Button();ActionAt(overview,details,"Details",427,17,100,34,false);
        details.Click+=delegate{Details();};
        overview.Controls.Add(new Panel{BackColor=line,Bounds=new Rectangle(22,91,505,1)});
        Caption(overview,"Virtual IP",22,103,142,23,13,muted);
        Caption(overview,"Connection",193,103,208,23,13,muted);
        Caption(overview,"Peers",452,103,76,23,13,muted);
        TextAt(overview,ip,"—",22,126,169,27,15,ink,true);
        TextAt(overview,path,"—",193,126,246,27,15,ink,true);
        TextAt(overview,peers,"—",452,126,76,27,15,ink,true);
        var access=Section(261,158);
        Caption(access,"Network ID",20,12,270,34,17,ink,true);
        Caption(access,"16 hexadecimal characters",316,14,214,30,13,muted);
        network.Bounds=new Rectangle(23,55,321,34);network.Font=new Font("Consolas",19,FontStyle.Regular,GraphicsUnit.Pixel);
        network.AccessibleName="Network ID";network.DropDownStyle=ComboBoxStyle.DropDown;
        network.MaxLength=64;network.IntegralHeight=false;network.DropDownHeight=160;access.Controls.Add(network);
        ActionAt(access,join,"Join network",358,51,169,38,true);join.Click+=delegate{Join();};
        network.KeyDown+=delegate(object sender,KeyEventArgs e){if(e.KeyCode==Keys.Enter){e.SuppressKeyPress=true;if(join.Enabled)Join();}};
        TextAt(access,note,"",20,94,510,54,14,muted);
        var settings=Section(433,189);
        Caption(settings,"Software updates",20,12,300,30,17,ink,true);
        TextAt(settings,updates,"",20,44,338,41,14,muted);
        ActionAt(settings,check,"Check now",363,22,164,38,false);
        check.Click+=delegate{
            long due;if(Restart(out due)!=""){PlanRestart();return;}
            if(Read("Offer")=="")Submit("--check");
            else if(MessageBox.Show(this,"Install the signed update and reconnect?","Update ZenTrust Connect",MessageBoxButtons.YesNo)==DialogResult.Yes)Submit("--apply");
        };
        automatic.Text="Automatic updates";automatic.Font=Face(14,true);automatic.ForeColor=ink;
        automatic.Bounds=new Rectangle(24,95,222,32);settings.Controls.Add(automatic);
        automatic.CheckedChanged+=delegate{if(!refreshing)Submit("--automatic "+(automatic.Checked?"on":"off"));};
        TextAt(settings,checkedAt,"",265,94,271,34,13,muted);
        Caption(settings,"Update source",22,138,165,31,14,ink,true);
        source.Items.AddRange(new[]{"Controller and zentryc.com","Controller only","zentryc.com only"});
        source.Bounds=new Rectangle(202,140,324,34);settings.Controls.Add(source);
        source.SelectionChangeCommitted+=delegate{Submit("--source "+sources[source.SelectedIndex]);};
        Caption(this,"Runs at startup. Closing this window keeps the agent connected.",24,626,550,37,13,muted);
        var menu=new ContextMenuStrip();
        menu.Items.Add("Open status",null,delegate{ShowStatus();});
        menu.Items.Add("Change network",null,delegate{ShowStatus();network.Focus();network.SelectAll();});
        menu.Items.Add("Connection details",null,delegate{ShowStatus();Details();});
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add("Exit tray",null,delegate{quit=true;Application.Exit();});
        tray.Icon=Icon;tray.ContextMenuStrip=menu;tray.Text=Text;tray.Visible=true;
        tray.MouseClick+=delegate(object sender,MouseEventArgs e){if(e.Button==MouseButtons.Left)ShowStatus();};
        FormClosing+=delegate(object sender,FormClosingEventArgs e){
            if(!quit&&e.CloseReason==CloseReason.UserClosing){e.Cancel=true;Hide();}
        };
        Resize+=delegate{if(WindowState==FormWindowState.Minimized)Hide();};
        Shown+=delegate{network.Focus();};
        ResumeLayout(true);
        RefreshState();
        timer.Tick+=delegate{RefreshState();};timer.Start();
    }
    protected override void Dispose(bool disposing){
        if(disposing){timer.Dispose();tray.Visible=false;tray.Dispose();}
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
