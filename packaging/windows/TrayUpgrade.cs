using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;
using System.Web.Script.Serialization;

// Trays predating 0.0.49 cannot refresh an open status window. Only during
// that upgrade, start the installed UI as the user in each affected session.
// The service never sends window messages or terminates a user process.
internal static class TrayUpgrade {
    [StructLayout(LayoutKind.Sequential,CharSet=CharSet.Unicode)]
    struct Startup {
        public int size;
        public string reserved,desktop,title;
        public int x,y,width,height,columns,rows,attributes,flags;
        public short show,reservedSize;
        public IntPtr reservedData,input,output,error;
    }
    [StructLayout(LayoutKind.Sequential)]
    struct Child {
        public IntPtr process,thread;
        public int pid,tid;
    }
    [DllImport("wtsapi32.dll",SetLastError=true)]
    static extern bool WTSQueryUserToken(int session,out IntPtr token);
    [DllImport("userenv.dll",SetLastError=true)]
    static extern bool CreateEnvironmentBlock(out IntPtr environment,IntPtr token,bool inherit);
    [DllImport("userenv.dll")]
    static extern bool DestroyEnvironmentBlock(IntPtr environment);
    [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
    static extern bool CreateProcessAsUser(IntPtr token,string application,StringBuilder command,
        IntPtr processSecurity,IntPtr threadSecurity,bool inherit,int flags,IntPtr environment,
        string directory,ref Startup startup,out Child child);
    [DllImport("kernel32.dll")]
    static extern bool CloseHandle(IntPtr handle);

    static void Start(string exe,Process tray){
        var command=new StringBuilder("\""+exe+"\" --refresh-tray "+tray.Id+" "+tray.StartTime.ToFileTimeUtc());
        var startup=new Startup{size=Marshal.SizeOf(typeof(Startup)),desktop=@"winsta0\default"};
        IntPtr token;
        if(!WTSQueryUserToken(tray.SessionId,out token))throw new Win32Exception();
        try{
            IntPtr environment;
            if(!CreateEnvironmentBlock(out environment,token,false))throw new Win32Exception();
            try{
                Child child;
                const int unicodeEnvironment=0x400;
                if(!CreateProcessAsUser(token,exe,command,IntPtr.Zero,IntPtr.Zero,false,unicodeEnvironment,
                    environment,Path.GetDirectoryName(exe),ref startup,out child))throw new Win32Exception();
                CloseHandle(child.thread);
                CloseHandle(child.process);
            }finally{DestroyEnvironmentBlock(environment);}
        }finally{CloseHandle(token);}
    }

    internal static bool Legacy(string previous){
        if(String.IsNullOrEmpty(previous))return false;
        var data=new JavaScriptSerializer().Deserialize<Dictionary<string,string>>(previous);
        string value;
        Version version;
        return data!=null && data.TryGetValue("version",out value) && Version.TryParse(value,out version)
            && version<new Version(0,0,49) && version<Version.Parse(BuildInfo.Version);
    }

    internal static void Refresh(string previous,EventLog log){
        // A tray or event log failure must never stop the tunnel service.
        Action<string> warn=delegate(string message){
            try{log.WriteEntry(message,EventLogEntryType.Warning);}catch(Exception){}
        };
        try{
            if(!Legacy(previous))return;
            var exe=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
                "ZenTrust Connect","ZenTrustConnect.exe");
            if(!String.Equals(exe,Path.Combine(AppDomain.CurrentDomain.BaseDirectory,"ZenTrustConnect.exe"),
                StringComparison.OrdinalIgnoreCase) ||
                AssemblyName.GetAssemblyName(exe).Version.ToString(3)!=BuildInfo.Version)return;
            using(var service=Process.GetCurrentProcess()){
                foreach(var tray in Process.GetProcessesByName("ZenTrustConnect"))using(tray){
                    try{
                        if(tray.SessionId==0 || tray.StartTime>=service.StartTime ||
                           !String.Equals(tray.MainModule.FileName,exe,StringComparison.OrdinalIgnoreCase))continue;
                        Start(exe,tray);
                    }catch(InvalidOperationException){} // Already closed or relaunched.
                    catch(Win32Exception e){warn("Tray handoff failed: "+e.NativeErrorCode);}
                }
            }
        }catch(Exception e){warn("Tray upgrade unavailable: "+e.GetType().Name);}
    }
}
