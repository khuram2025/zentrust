using System;
using System.Reflection;
using System.Drawing;
using System.Windows.Forms;
using System.IO;

class ViewTest {
    [STAThread] static int Main(string[] args){
        Application.EnableVisualStyles();
        Application.SetCompatibleTextRenderingDefault(false);
        var t=Assembly.LoadFrom(Path.Combine(args[0],"ZenTrustConnect.exe")).GetType("ConnectClient");
        using(var f=(Form)Activator.CreateInstance(t)){
            f.ShowInTaskbar=false;
            f.Opacity=0;
            f.Show();
            Application.DoEvents();
            var flags=BindingFlags.Instance|BindingFlags.NonPublic;
            var id=(ComboBox)t.GetField("network",flags).GetValue(f);
            var settings=(Form)t.GetField("settingsWindow",flags).GetValue(f);
            if(id.Visible||id.Width<180||id.FindForm()!=settings)return 1;
            var icon=(NotifyIcon)t.GetField("tray",flags).GetValue(f);
            if(!icon.Visible||icon.Icon==null)return 2;
            f.Close();
            if(f.Visible||f.IsDisposed)return 3;
            typeof(NotifyIcon).GetMethod("OnMouseClick",flags).Invoke(icon,new object[]{new MouseEventArgs(MouseButtons.Left,1,10,10,0)});
            if(!f.Visible)return 4;
            using(var bmp=new Bitmap(f.Width,f.Height)){
                f.DrawToBitmap(bmp,new Rectangle(Point.Empty,bmp.Size));
                bmp.Save(Path.Combine(args[1],"preview.png"));
            }
            settings.Opacity=0;
            settings.Show(f);
            Application.DoEvents();
            if(!id.Visible || !((Button)t.GetField("check",flags).GetValue(f)).Visible)return 5;
            using(var bmp=new Bitmap(settings.Width,settings.Height)){
                settings.DrawToBitmap(bmp,new Rectangle(Point.Empty,bmp.Size));
                bmp.Save(Path.Combine(args[1],"settings.png"));
            }
            Console.WriteLine(id.AccessibleName+" "+id.Enabled+" "+icon.Text+" "+f.Width+"x"+f.Height);
        }
        return 0;
    }
}
