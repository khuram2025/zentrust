using System;
using System.Collections.Generic;
using System.Drawing;
using System.Web.Script.Serialization;
using System.Windows.Forms;

// The devices this computer may reach: how each is connected, how long a
// round trip takes, and why one is on the relay and what to change.
sealed partial class ConnectClient {
    readonly Button viewPeers=new Button();
    readonly Form peersWindow=new Form();
    readonly ListView peerList=new ListView();
    readonly Label peerSummary=new Label(),peerAdvice=new Label();
    string shownPeers="",peerCount="";
    static readonly Dictionary<string,string[]> relayWords=new Dictionary<string,string[]>{
        {"policy_relay_only",new[]{"Set by the network","This network allows only the relay. Only its administrator can change that."}},
        {"local_relay_only",new[]{"Set on this computer","This computer was set to use only the relay."}},
        {"udp_blocked",new[]{"UDP is blocked here","The network this computer is on blocks UDP. Another network, or allowing outgoing UDP in its firewall, makes direct connections possible."}},
        {"no_candidates",new[]{"No address to try","The other device has not said where it can be reached. Check its network connection."}},
        {"probing",new[]{"Still trying","The two devices are still trying to connect directly. This takes up to a minute."}},
        {"direct_lost",new[]{"Direct path lost","A direct connection worked before and stopped. The devices keep trying."}},
        {"no_response",new[]{"No direct answer","Check the firewall and NAT rules for UDP 41746 on this PC."}},
        {"symmetric_nat_suspected",new[]{"Router changes ports","The router may change ports per destination. Check NAT rules for UDP 41746 on this PC."}}
    };
    static string[] RelayWords(string reason){
        string[] words;
        return relayWords.TryGetValue(reason,out words)?words:new[]{"Not reported","The client did not say why this device is on the relay."};
    }
    void BuildPeers(){
        peersWindow.SuspendLayout();
        peersWindow.AutoScaleDimensions=new SizeF(96,96);peersWindow.AutoScaleMode=AutoScaleMode.Dpi;
        peersWindow.Text="Peers";peersWindow.Icon=Icon;peersWindow.Font=Font;peersWindow.BackColor=canvas;
        peersWindow.StartPosition=FormStartPosition.CenterParent;
        peersWindow.MaximizeBox=peersWindow.MinimizeBox=peersWindow.ShowInTaskbar=false;
        peersWindow.ClientSize=new Size(660,430);peersWindow.MinimumSize=new Size(560,360);
        TextAt(peersWindow,peerSummary,"",16,10,628,28,14,muted);
        peerSummary.Anchor=AnchorStyles.Top|AnchorStyles.Left|AnchorStyles.Right;
        peerList.Bounds=new Rectangle(16,44,628,250);
        peerList.Anchor=AnchorStyles.Top|AnchorStyles.Bottom|AnchorStyles.Left|AnchorStyles.Right;
        peerList.View=View.Details;peerList.FullRowSelect=true;peerList.MultiSelect=false;peerList.HideSelection=false;
        peerList.HeaderStyle=ColumnHeaderStyle.Nonclickable;peerList.BorderStyle=BorderStyle.FixedSingle;
        peerList.AccessibleName="Peers";peerList.ForeColor=ink;
        peerList.Columns.Add("Device",200);peerList.Columns.Add("Connection",120);
        peerList.Columns.Add("Round trip",100);peerList.Columns.Add("Why relayed",184);
        peerList.SelectedIndexChanged+=delegate{AdvisePeer();};
        peersWindow.Controls.Add(peerList);
        TextAt(peersWindow,peerAdvice,"",16,302,628,72,14,ink);
        peerAdvice.TextAlign=ContentAlignment.TopLeft;
        peerAdvice.Anchor=AnchorStyles.Bottom|AnchorStyles.Left|AnchorStyles.Right;
        var close=new Button();ActionAt(peersWindow,close,"Close",530,380,114,36,false);
        close.Anchor=AnchorStyles.Bottom|AnchorStyles.Right;
        close.DialogResult=DialogResult.Cancel;peersWindow.CancelButton=close;
        peersWindow.ResumeLayout(true);
    }
    void ShowPeers(){
        if(peersWindow.Visible){peersWindow.Activate();return;}
        if(!viewPeers.Enabled)return;
        shownPeers="";
        FillPeers(true);
        peersWindow.ShowDialog(this);
    }
    void AdvisePeer(){
        if(peerList.SelectedItems.Count==0){peerAdvice.Text="Choose a device to see more.";return;}
        var row=(string[])peerList.SelectedItems[0].Tag;
        peerAdvice.Text=row[1]=="direct"?row[0]+": traffic goes straight between the two devices.":
            row[1]=="none"?row[0]+": no answer in the last minutes. The device may be off or without a network.":
            row[0]+": "+RelayWords(row[3])[1]+" Relayed traffic is encrypted in the same way, only slower.";
    }
    // Keeps the selection and the scroll position while the list refreshes.
    void FillPeers(bool connected){
        string raw=connected?Value("paths","[]"):"[]",relay=connected?Value("relay"):"";
        if(raw+relay==shownPeers)return;
        shownPeers=raw+relay;
        List<string[]> rows;
        try{rows=new JavaScriptSerializer().Deserialize<List<string[]>>(raw)??new List<string[]>();}
        catch(Exception){rows=new List<string[]>();}
        rows.RemoveAll(delegate(string[] r){return r==null||r.Length<4;});
        string chosen=peerList.SelectedItems.Count>0?((string[])peerList.SelectedItems[0].Tag)[0]:"";
        int top=peerList.TopItem==null?0:peerList.TopItem.Index,direct=0,relayed=0;
        peerList.BeginUpdate();
        peerList.Items.Clear();
        foreach(var row in rows){
            if(row[1]=="direct")direct++;else if(row[1]=="relay")relayed++;
            var item=new ListViewItem(new[]{row[0],row[1]=="direct"?"Direct":row[1]=="relay"?"Relayed":"No answer",
                row[2]==""?"—":row[2]+" ms",row[1]=="relay"?RelayWords(row[3])[0]:""}){Tag=row,UseItemStyleForSubItems=false};
            item.SubItems[1].ForeColor=row[1]=="direct"?green:row[1]=="relay"?Color.FromArgb(143,97,0):muted;
            peerList.Items.Add(item);
            if(row[0]==chosen)item.Selected=true;
        }
        if(top>0&&top<peerList.Items.Count)peerList.TopItem=peerList.Items[top];
        peerList.EndUpdate();
        peerSummary.Text=rows.Count==0?"No device this computer may reach.":
            direct+" direct · "+relayed+" relayed · "+(rows.Count-direct-relayed)+" not answering"+
            (relay==""?"":"     Round trip to the relay: "+relay+" ms");
        // The same rows as in this window: devices that are away do not count.
        peerCount=rows.Count==0?"None":(direct+relayed)+" of "+rows.Count+" connected";
        deviceNote.Text=direct+relayed==0?"":direct+" direct, "+relayed+" relayed";
        AdvisePeer();
    }
}
