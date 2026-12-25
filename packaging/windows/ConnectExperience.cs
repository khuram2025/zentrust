using System;
using System.Collections.Generic;
using System.Drawing;
using System.Runtime.InteropServices;
using System.Windows.Forms;

sealed partial class ConnectClient {
    readonly Button disconnect=new Button(),reconnect=new Button(),copyId=new Button(),copyIp=new Button();
    readonly Label duration=new Label(),latency=new Label(),dns=new Label(),routes=new Label(),deviceNote=new Label();
    readonly Queue<string> history=new Queue<string>();
    readonly ToolTip hints=new ToolTip();
    Dictionary<string,string> names=new Dictionary<string,string>();
    string namesRaw="",previousEvent="",statusCode="";
    void CopyValue(string text){
        if(String.IsNullOrEmpty(text)||text=="—")return;
        try{Clipboard.SetText(text);Inform("Copied to clipboard.",2);}
        catch(ExternalException){Inform("Clipboard busy. Try again.",4);}
    }
    void DrawProfile(object sender,DrawItemEventArgs e){
        if(e.Index<0||e.Index>=network.Items.Count)return;
        string id=(string)network.Items[e.Index],name;
        names.TryGetValue(id,out name);
        if(Value("network")==id)name=Value("name",name);
        bool selected=(e.State&DrawItemState.Selected)!=0;
        using(var brush=new SolidBrush(selected?blue:Color.White))e.Graphics.FillRectangle(brush,e.Bounds);
        var rect=Rectangle.Inflate(e.Bounds,-6,0);
        int width=Math.Min(Math.Max(0,rect.Width),TextRenderer.MeasureText(id+"   ",Font).Width);
        var flags=TextFormatFlags.VerticalCenter|TextFormatFlags.SingleLine|TextFormatFlags.NoPrefix|TextFormatFlags.EndEllipsis;
        var code=new Rectangle(rect.Right-width,rect.Top,width,rect.Height);
        TextRenderer.DrawText(e.Graphics,id,Font,code,selected?Color.White:muted,flags);
        var title=new Rectangle(rect.Left,rect.Top,rect.Width-width,rect.Height);
        TextRenderer.DrawText(e.Graphics,String.IsNullOrEmpty(name)?"Network":name,Font,title,selected?Color.White:ink,
            flags);
    }
    void ShowMetrics(bool connected,string dnsState){
        long seconds;
        duration.Text=connected&&long.TryParse(Value("duration"),out seconds)&&seconds>=0?
            String.Format("{0:00}:{1:00}:{2:00}",seconds/3600,seconds/60%60,seconds%60):"—";
        latency.Text=(connected||Offline)&&Value("latency")!=""?Value("latency")+" ms":"—";
        bool checking=statusCode=="Syncing";
        dns.Text=dnsState.StartsWith("Could not apply")?"Error":
            Offline&&Value("dns")==""?"Not checked":
            connected||Offline?(Value("dns","0")=="0"?"System DNS":"Split · "+Value("dns")):
            checking?"Checking":"—";
        routes.Text=Offline&&Value("routes")==""?"Not checked":
            connected||Offline?Value("routes","—")+" applied":checking?"Checking":"—";
        dns.ForeColor=dnsState.StartsWith("Could not apply")?Color.IndianRed:ink;
        copyId.Enabled=Value("network")!="";copyIp.Enabled=(connected||Offline)&&ip.Text!="—";
    }
    void RecordEvent(string status,string update){
        string entry=status+" | Controller "+PathEvent()+" | DNS "+dns.Text+" | Routes "+routes.Text+" | "+update;
        if(entry==previousEvent)return;
        previousEvent=entry;
        if(history.Count==80)history.Dequeue();
        history.Enqueue(DateTime.Now.ToString("HH:mm:ss")+"   "+entry);
    }
    string Details(){
        return "Status    "+state.Text+"\r\nComputer    "+Environment.MachineName+
            "\r\nNetwork    "+Value("name","—")+"\r\nNetwork ID    "+Value("network","—")+
            "\r\nDevice ID    "+Value("device","—")+
            "\r\nNetwork health    "+(statusCode=="Connected"||Offline?Value("health","No report"):"Unavailable")+
            "\r\nVirtual IP    "+ip.Text+PathDetails()+
            "\r\nDiscovery service    "+Value("host","—")+
            "\r\nDevices    "+peers.Text+(deviceNote.Text==""?"":"     "+deviceNote.Text)+
            "     Best direct device latency    "+latency.Text+
            "\r\nDNS    "+dns.Text+"     Routes    "+routes.Text+
            "\r\nDuration    "+duration.Text+
            "\r\nZenTrust Connect    "+BuildInfo.Version;
    }
    void Diagnostics(){
        using(var dlg=new Form{Text="Connection details",Icon=Icon,StartPosition=FormStartPosition.CenterParent,
            ClientSize=new Size(640,475),MinimumSize=new Size(480,360),Font=Font,BackColor=canvas,
            AutoScaleMode=AutoScaleMode.Dpi}){
            var log=new List<string>(history);log.Reverse();
            var text=new TextBox{Multiline=true,ReadOnly=true,ScrollBars=ScrollBars.Vertical,BackColor=Color.White,ForeColor=ink,
                Bounds=new Rectangle(16,16,608,392),Anchor=AnchorStyles.Top|AnchorStyles.Bottom|AnchorStyles.Left|AnchorStyles.Right,
                Text=Details()+"\r\n\r\nSession log · newest first\r\n"+String.Join("\r\n",log)};
            dlg.Controls.Add(text);
            var copy=new Button();ActionAt(dlg,copy,"Copy diagnostics",16,420,194,38,false);
            copy.Anchor=AnchorStyles.Bottom|AnchorStyles.Left;
            copy.Click+=delegate{CopyValue(text.Text);copy.Text=note.Text;};
            var close=new Button();ActionAt(dlg,close,"Close",510,420,114,38,false);
            close.Anchor=AnchorStyles.Bottom|AnchorStyles.Right;
            close.DialogResult=DialogResult.Cancel;dlg.CancelButton=close;
            dlg.Shown+=delegate{text.Select(0,0);};
            dlg.ShowDialog(this);
        }
    }
}
