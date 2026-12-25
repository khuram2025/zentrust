using System;
using System.Collections.Generic;
using System.Drawing;
using System.Windows.Forms;

// How this computer reaches the controller, and why it goes through a
// gateway. How it reaches each device is separate: see ConnectPeers.cs.
sealed partial class ConnectClient {
    readonly Label pathRtt=new Label(),pathSeen=new Label(),pathWhy=new Label();
    string pathReason="",pathProof="",pathSince="";
    static readonly Dictionary<string,string> gatewayWords=new Dictionary<string,string>{
        {"no_address","No direct address is offered by this network."},
        {"refused","Nothing accepts connections at the direct address."},
        {"unreachable","There is no way from here to the direct address."},
        {"timed_out","The direct address did not answer."},
        {"wrong_identity","Something else answers at the direct address, so it is not used."},
        {"inside_tunnel","The direct address leads through ZenTrust itself, so it is not used."},
        {"failed","The direct address answered, but no connection could be completed."},
        {"unstable","The direct path was unstable; waiting before it is used again."}
    };
    // The signed policy still applies, but nobody answers.
    bool Offline{get{return statusCode=="Working offline";}}
    static string PathWords(string path,string gateway){
        return path=="lan"?"Direct, private network":path=="wan"?"Direct, public address":path=="enrolled"?"Direct":
            path!="gateway"?"Connected":gateway==""?"Through a ZenTrust gateway":"Through gateway "+gateway;
    }
    static string Moment(string stamp,string today="T"){
        long at;
        if(!long.TryParse(stamp,out at)||at<=0||at>=253402300800L)return "";
        var when=DateTimeOffset.FromUnixTimeSeconds(at).LocalDateTime;
        return when.ToString(when.Date==DateTime.Today?today:"g");
    }
    void BuildPath(Control card,int top){
        Caption(card,"Controller",19,top,150,20,13,muted);
        TextAt(card,pathSeen,"",262,top,270,20,13,muted);pathSeen.TextAlign=ContentAlignment.MiddleRight;
        TextAt(card,path,"—",19,top+20,425,26,15,ink,true);
        TextAt(card,pathRtt,"",448,top+20,84,26,15,ink,true);pathRtt.TextAlign=ContentAlignment.MiddleRight;
        TextAt(card,pathWhy,"",19,top+46,513,20,13,muted);
    }
    void ShowPath(bool live){
        bool known=live&&view.ContainsKey("control_connected"),answers=known&&Value("control_connected")!="";
        bool expired=statusCode=="Policy expired",lost=Offline||expired;
        string text="—",why="",reason=Value("control_reason"),proof=Value("control_recovery"),
            until=Moment(Value("policy_until"),"g");
        pathReason=pathProof=pathSince="";
        if(lost && !answers){
            text="Not reachable";
            why=expired?"The last signed policy has expired.":until==""?"":"The last signed policy is valid until "+until+".";
        }else if(answers){
            string way=Value("control_path");
            pathSince=Moment(Value("control_since"));
            text=PathWords(way,Value("control_gateway"));
            if(way=="gateway" && reason!="" && !gatewayWords.TryGetValue(reason,out pathReason))
                pathReason="A direct path is not in use at the moment.";
            if(proof!="" && (way=="gateway"||way=="wan"))
                pathProof=(way=="wan"?"A better direct path":"Direct path")+" is back: check "+proof.Replace("/"," of ")+".";
            why=expired?"The last signed policy has expired.":pathProof!=""?pathProof:pathReason!=""?pathReason:pathSince==""?"":"On this path since "+pathSince+".";
        }else if(known && statusCode!="Disconnected")
            text=statusCode=="Syncing"||statusCode=="Connecting"||statusCode=="Connected"?"Connecting…":"Not connected";
        else if(!known && statusCode=="Connected")text=Value("route","—"); // from an older service
        string seen=(known||lost) && statusCode!="Disconnected"?Moment(Value("control_checked")):"";
        path.Text=text;
        path.ForeColor=lost && !answers?Color.FromArgb(161,91,10):ink;
        pathRtt.Text=answers&&Value("control_rtt")!=""?Value("control_rtt")+" ms":"";
        pathSeen.Text=seen==""?"":"Last answer "+seen;
        pathWhy.Text=why;
        string hint=text+"\nOnly how this computer reaches the controller. Traffic to other devices takes its own paths.";
        if(hints.GetToolTip(path)!=hint)hints.SetToolTip(path,hint);
    }
    // Measurements change all the time and stay out of the session log.
    string PathEvent(){return path.Text+(pathReason==""?"":" ("+pathReason.TrimEnd('.')+")");}
    string PathDetails(){
        if(!view.ContainsKey("control_connected"))
            return "\r\nConnection    "+path.Text+"\r\nLast tunnel session    "+LocalTime(Value("last"));
        string seen=Moment(Value("control_checked")),tried=Moment(Value("control_direct_checked")),until=Moment(Value("policy_until"),"g");
        string info="\r\nController    "+path.Text+(pathRtt.Text==""?"":"     Round trip    "+pathRtt.Text)+
            "\r\nLast answer    "+(seen==""?"—":seen)+(pathSince==""?"":"     On this path since    "+pathSince);
        if(pathReason!="")info+="\r\nWhy not direct    "+pathReason+(tried==""?"":"     Last tried    "+tried);
        if(pathProof!="")info+="\r\n"+pathProof;
        return info+"\r\nSigned policy valid until    "+(until==""?"—":until);
    }
}
