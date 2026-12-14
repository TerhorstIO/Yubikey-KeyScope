using System;
using System.IO;
using System.Text;
using System.Text.RegularExpressions;
using System.Drawing;
using System.Diagnostics;
using System.Windows.Forms;
using System.Collections.Generic;
using System.Threading.Tasks;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Runtime.InteropServices;

partial class Inspector : Form {
 static string cli=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),"Yubico","YubiKey Manager CLI","ykman.exe");
 static string device="";
 static Encoding utf=new UTF8Encoding(false);
 class Result {
  public string value="",error="";
  public bool ok {get{return error=="";}}
  public bool missing {get{return Regex.IsMatch(error,@"SW=0x6A(82|88)|No certificate found|No key stored",RegexOptions.IgnoreCase);}}
  public string status {get{return ok?"Gelesen":missing?"Leer":"Offen";}}
  public override string ToString(){return ok?(value==""?"Keine Einträge zurückgegeben.":value):error;}
 }
 static Result Read(string cmd,System.Security.SecureString secret=null,bool hex=false,byte[] payload=null){
  var r=new Result();
  try{
   var start=new ProcessStartInfo(cli,device+cmd){UseShellExecute=false,CreateNoWindow=true,RedirectStandardInput=true,RedirectStandardError=true,RedirectStandardOutput=true,StandardErrorEncoding=utf};
   if(secret!=null){
    start.FileName=Path.Combine(AppDomain.CurrentDomain.BaseDirectory,"PinHost.exe");
    start.Arguments="\""+cli+"\" \""+device+cmd+"\"";
   }
   using(var p=Process.Start(start))using(var stream=new MemoryStream()){
    if(secret!=null){
     IntPtr ptr=Marshal.SecureStringToGlobalAllocUnicode(secret);
     try{
      using(var writer=new BinaryWriter(p.StandardInput.BaseStream)){
       if(payload!=null){writer.Write(-payload.Length);writer.Write(payload);}
       writer.Write(secret.Length);
       for(int i=0;i<secret.Length;i++)writer.Write((ushort)Marshal.ReadInt16(ptr,i*2));
      }
     }finally{Marshal.ZeroFreeGlobalAllocUnicode(ptr);}
    }else {if(payload!=null)p.StandardInput.BaseStream.Write(payload,0,payload.Length);p.StandardInput.Close();}
    var err=p.StandardError.ReadToEndAsync();
    var output=p.StandardOutput.BaseStream.CopyToAsync(stream);
    if(!p.WaitForExit(secret!=null?16000:3500)){p.Kill();throw new Exception("Zeitüberschreitung");}
    output.Wait();
    var bytes=stream.ToArray();
    r.value=hex?BitConverter.ToString(bytes).Replace('-',' '):utf.GetString(bytes).Trim();
    if(p.ExitCode!=0)r.error=err.Result.Trim().Length>0?err.Result.Trim():"Abgebrochen oder Zugriff fehlgeschlagen. "+r.value;
   }
  }catch(Exception e){r.error=e.Message;}

  return r;
 }
 class Entry {
  public string group,name,state,body,action;
  public Entry(string g,string n,string s,string b,string a=null){group=g;name=n;state=s;body=b;action=a;}
 }
 static string Section(string cmd,Result r){return "ykman "+cmd+"\n\n"+r+"\n\n";}
 static Entry Keys(string app,string id,string label,string group){
  string prefix=app+" keys ",cmd=prefix+"info "+id,cert=app+" certificates export "+id+" -";
  var key=Read(cmd);var x=Read(cert);
  string body=Section(cmd,key),state=key.ok?"Key":key.missing?"–":"?";
  if(key.ok){string pub=prefix+"export "+id+" -";body+=Section(pub,Read(pub));}
  return Certificates(group,id.ToUpper()+"   "+label,state+" / ",body,cert,x);
 }
 static Entry Certificates(string group,string name,string state,string body,string cmd,Result x){
  var matches=Regex.Matches(x.value,@"-----BEGIN CERTIFICATE-----([\s\S]*?)-----END CERTIFICATE-----");
  string status=x.missing?"–":"?";
  foreach(Match m in matches)try{
   using(var c=new X509Certificate2(Convert.FromBase64String(m.Groups[1].Value)))
   using(var sha=SHA256.Create()){
    var date=c.NotAfter<DateTime.Now?"Abgelaufen":c.NotBefore>DateTime.Now?"Noch nicht gültig":"Im Zeitraum";
    status=c.NotAfter<DateTime.Now?"Zert. ↓":"Zert.";
    body+=date+"   •   "+c.NotBefore.ToShortDateString()+" – "+c.NotAfter.ToShortDateString()+"\nInhaber     "+c.Subject+"\nAussteller  "+c.Issuer+"\nSeriennr.   "+c.SerialNumber+"\nSHA-256     "+BitConverter.ToString(sha.ComputeHash(c.RawData))+"\nSignatur    "+c.SignatureAlgorithm.FriendlyName+"\n";
    foreach(X509Extension ext in c.Extensions)body+="\n"+ext.Oid.FriendlyName+"\n"+ext.Format(true)+"\n";
    body+="\n";
   }
  }catch(Exception e){body+="Lesefehler: "+e.Message+"\n";}
  return new Entry(group,name,state+status,body+Section(cmd,x));
 }
 static System.Security.SecureString Ask(Form owner,string title,string hint){
  using(var box=new Form{Text="KeyScope · "+title,Font=owner.Font,ClientSize=new Size(490,230),StartPosition=FormStartPosition.CenterParent,FormBorderStyle=FormBorderStyle.FixedDialog,MaximizeBox=false,MinimizeBox=false}){
   var field=new TextBox{UseSystemPasswordChar=true,MaxLength=255,Bounds=new Rectangle(20,114,450,32),TabIndex=0};
   var ok=new Button{DialogResult=DialogResult.OK,Enabled=false,Bounds=new Rectangle(290,164,180,42)};
   Style(ok,"Auslesen");
   var skip=new Button{Text="Überspringen",DialogResult=DialogResult.Cancel,Bounds=new Rectangle(20,164,160,42)};
   field.TextChanged+=delegate{ok.Enabled=field.TextLength>0;};
   box.Controls.AddRange(new Control[]{field,ok,skip,new Label{Text=title+"   ·   "+ownerDevice(owner),Bounds=new Rectangle(20,16,450,28),ForeColor=teal},new Label{Text=hint+"\nNur für diesen Scan. Fehleingaben können den Zugang sperren.",Bounds=new Rectangle(20,47,455,65)}});
   box.AcceptButton=ok;box.CancelButton=skip;box.ActiveControl=field;
   if(box.ShowDialog(owner)!=DialogResult.OK)return null;
   var secret=new System.Security.SecureString();
   foreach(char ch in field.Text)secret.AppendChar(ch);
   field.Clear();secret.MakeReadOnly();return secret;
  }
 }
 static string ownerDevice(Form owner){return ((Inspector)owner).devices.Text;}
 static Result Protected(string cmd,System.Security.SecureString secret){
  return Read(cmd,secret,cmd.StartsWith("piv objects"));
 }
 async Task<Dictionary<string,Result>> Authenticate(){
  var data=new Dictionary<string,Result>();
  foreach(string app in new[]{"piv","fido","oath"}){
   string info=app+" info";
   var state=await Task.Run(()=>Read(info));data[info]=state;
   if(!state.ok)continue;
   string[] commands;
   string title,hint;
   if(app=="piv"){
    if(Regex.IsMatch(state.value,@"PIN tries remaining:\s*0"))continue;
    commands=new[]{"piv objects export 5fc109 -","piv objects export 5fc103 -","piv objects export 5fc108 -","piv objects export 5fc121 -"};
    title="PIV-PIN";var tries=Regex.Match(state.value,@"PIN tries remaining:\s*([0-9/]+)");
    hint="Geschützte PIV-Datenobjekte"+(tries.Success?" · Versuche übrig "+tries.Groups[1].Value:"");
   }else if(app=="fido"){
    if(Regex.IsMatch(state.value,@"PIN:\s*Not set",RegexOptions.IgnoreCase))continue;
    commands=devices.Text.IndexOf("Bio",StringComparison.OrdinalIgnoreCase)>=0?new[]{"fido credentials list --csv","fido fingerprints list"}:new[]{"fido credentials list --csv"};
    title="FIDO2-PIN";hint="Auffindbare Passkeys und ggf. Fingerabdruck-Einträge";
   }else{
    if(Regex.IsMatch(state.value,@"Password protection:\s*disabled",RegexOptions.IgnoreCase))continue;
    commands=new[]{"oath accounts list -H -o -P"};title="OATH-Passwort";hint="TOTP- und HOTP-Konten einschließlich versteckter Einträge";
   }
   status.Text="   "+hint;
   using(var secret=Ask(this,title,hint)){
    bool stopped=secret==null;
    foreach(var cmd in commands){
     if(stopped){data[cmd]=new Result{error=secret==null?"Übersprungen":"Nach Fehler nicht erneut versucht."};continue;}
     var result=await Task.Run(()=>Protected(cmd,secret));data[cmd]=result;
     stopped=!result.ok&&!result.missing;
     if(IsDisposed)return data;
    }
   }
  }
  return data;
 }
 static IEnumerable<Entry> Scan(Dictionary<string,Result> data=null){
  if(data==null)data=new Dictionary<string,Result>();
  foreach(string line in new[]{"Gerät|Übersicht|info","Gerät|CLI-Version|version","PIV|Gesamtstatus|piv info","FIDO|FIDO2 & U2F|fido info","FIDO|Passkeys|fido credentials list --csv","FIDO|Fingerabdrücke|fido fingerprints list","OTP|Yubico OTP · 1 & 2|otp info","OATH|Schutzstatus|oath info","OATH|TOTP & HOTP|oath accounts list -H -o -P","HSM|YubiHSM Auth|hsmauth info","HSM|Zugangsdaten|hsmauth credentials list","SCP|Security Domain|sd info","OpenPGP|Gesamtstatus|openpgp info"}){
   var f=line.Split('|');string cmd=f[2];
   bool auth=cmd.Contains(" list")&&!cmd.StartsWith("hsm");
   if(!data.ContainsKey(cmd)&&cmd.StartsWith("fido ")&&auth){yield return new Entry(f[0],f[1],"Manuell","Über „Geschützt abrufen“ abrufen. Die Eingabe erfolgt im geschützten Dialog.\n\nNur auffindbare Passkeys bzw. registrierte Fingerabdruck-Einträge auf unterstützten Geräten.\nWindows kann erhöhte Rechte verlangen.\n\nykman "+cmd,cmd);continue;}
   var r=data.ContainsKey(cmd)?data[cmd]:Read(cmd);
   yield return new Entry(f[0],f[1],r.status,Section(cmd,r),auth?cmd:null);
   if(cmd=="sd info")foreach(Match m in Regex.Matches(r.value,@"KID=0x([\da-fA-F]+), KVN=0x([\da-fA-F]+)")){
    string pair=m.Groups[1].Value+" "+m.Groups[2].Value,chain="sd keys export "+pair+" -";
    yield return Certificates("SCP","Kette "+pair,"","",chain,Read(chain));
   }
  }
  foreach(var item in new[]{"9a Anmeldung","9c Signatur","9d Verschlüsselung","9e Kartenprüfung","f9 Attestierung"})yield return Keys("piv",item.Substring(0,2),item.Substring(3),"PIV");
  for(int i=0;i<20;i++)yield return Keys("piv",(130+i).ToString("x2"),"Retired "+(i+1),"Retired");
  foreach(string id in new[]{"sig","dec","aut","att"})yield return Keys("openpgp",id,"OpenPGP","OpenPGP");
  foreach(string item in new[]{"5fc109 Printed Information","5fc103 Fingerprints","5fc108 Facial Image","5fc121 Iris","5fc102 CHUID","5fc107 CCC","5fc10c Key History","5fc106 Security Object","7e Discovery","5fc122 Secure Messaging","5fc123 Pairing Code Reference"}){
   var cmd="piv objects export "+item.Split(' ')[0]+" -";
   bool locked=Regex.IsMatch(item,@"^5fc(109|103|108|121) ");var r=data.ContainsKey(cmd)?data[cmd]:locked?new Result{error="Keine PIV-Anmeldung."}:Read(cmd,null,true);
   yield return new Entry("Objekte",item,r.status,Section(cmd,r),locked?cmd:null);
  }
 }
 ComboBox devices=new ComboBox(),groups=new ComboBox();
 ListView list=new ListView();
 RichTextBox detail=new RichTextBox();
 Label heading=new Label(),status=new Label();
 Button custom=new Button(); Button scan=new Button(),unlock=new Button();
 List<Entry> entries=new List<Entry>();
 bool busy;
 static Color teal=Color.FromArgb(0,113,107);
 static void Style(Button b,string caption){
  b.Text=caption;b.BackColor=teal;b.ForeColor=Color.White;b.FlatStyle=FlatStyle.Flat;b.FlatAppearance.BorderSize=0;b.Cursor=Cursors.Hand;
 }
 Inspector(){
  Text="KeyScope   /   YubiKey Inspector";Font=new Font("Segoe UI",10);ClientSize=new Size(1170,760);MinimumSize=new Size(980,600);BackColor=Color.White;StartPosition=FormStartPosition.CenterScreen;
  var top=new Panel{Dock=DockStyle.Top,Height=78,BackColor=Color.FromArgb(19,38,53)};
  top.Controls.Add(new Label{Text="KeyScope",Font=new Font("Segoe UI",19,FontStyle.Bold),ForeColor=Color.White,Bounds=new Rectangle(22,16,178,46)});
  devices.DropDownStyle=groups.DropDownStyle=ComboBoxStyle.DropDownList;
  devices.SetBounds(205,25,430,32);Style(scan,"Neu einlesen");scan.SetBounds(650,19,144,39);
  Style(importButton,"OTP importieren");importButton.SetBounds(805,19,145,39);var sources=new ContextMenuStrip();sources.Items.Add("KeePass-XML …",null,async delegate{await ImportXml();});sources.Items.Add("Bitwarden …",null,async delegate{await ImportXml(true);});importButton.Click+=delegate{sources.Show(importButton,0,importButton.Height);};top.Controls.AddRange(new Control[]{devices,scan,importButton});
  status.Dock=DockStyle.Bottom;status.Height=38;status.TextAlign=ContentAlignment.MiddleLeft;status.BackColor=Color.AliceBlue;
  var left=new Panel{Dock=DockStyle.Left,Width=400,Padding=new Padding(16)};
  groups.Items.AddRange(new object[]{"Alle Bereiche","Gerät","PIV","Retired","Objekte","FIDO","OTP","OATH","OpenPGP","HSM","SCP"});groups.SelectedIndex=0;groups.Dock=DockStyle.Top;
  list.Dock=DockStyle.Fill;list.View=View.Details;list.FullRowSelect=true;list.ShowItemToolTips=true;list.HideSelection=false;list.MultiSelect=false;list.BorderStyle=BorderStyle.None;
  list.Columns.Add("Bereich",82);list.Columns.Add("Eintrag",164);list.Columns.Add("Befund",102);
  Style(custom,"PIV-Objekt per Hex-ID lesen");
  custom.Dock=DockStyle.Bottom;custom.Height=38;
  custom.Click+=async delegate{
   if(busy||devices.SelectedIndex<0)return;
   using(var dialog=new Form{Text="PIV-Datenobjekt",StartPosition=FormStartPosition.CenterParent,ClientSize=new Size(360,120),Font=Font,FormBorderStyle=FormBorderStyle.FixedDialog}){
    var field=new TextBox{Bounds=new Rectangle(16,18,320,30),Text="5FC10C",MaxLength=6};
    var go=new Button{Bounds=new Rectangle(16,60,320,40),DialogResult=DialogResult.OK};
    Style(go,"Objekt lesen");dialog.Controls.AddRange(new Control[]{field,go});dialog.AcceptButton=go;
    if(dialog.ShowDialog(this)!=DialogResult.OK)return;
    string id=field.Text.Trim().ToUpperInvariant();
    if(!Regex.IsMatch(id,@"\A(?:[A-F0-9]{2}){1,3}\z")){MessageBox.Show("Bitte 2, 4 oder 6 Hex-Zeichen eingeben.");return;}
    SetBusy(true);
    string cmd="piv objects export "+id+" -";
    var result=await Task.Run(()=>Read(cmd,null,true));
    groups.SelectedItem="Objekte";
    var entry=new Entry("Objekte",id,result.status,Section(cmd,result));
    entries.Add(entry);AddRow(entry);list.SelectedItems.Clear();var row=list.Items[list.Items.Count-1];row.Selected=true;row.EnsureVisible();SetBusy(false);Summary();
   }
  };
  left.Controls.Add(custom);
  left.Controls.Add(list);left.Controls.Add(groups);
  var right=new Panel{Dock=DockStyle.Fill,Padding=new Padding(14,16,20,12)};
  heading.Dock=DockStyle.Top;heading.Height=48;heading.Font=new Font("Segoe UI",15,FontStyle.Bold);heading.ForeColor=teal;
  detail.Dock=DockStyle.Fill;detail.ReadOnly=true;detail.DetectUrls=false;detail.Font=new Font("Consolas",10);detail.BorderStyle=BorderStyle.None;detail.BackColor=Color.FromArgb(245,248,250);
  Style(unlock,"Geschützt abrufen");unlock.Dock=DockStyle.Bottom;unlock.Height=40;unlock.Visible=false;
  right.Controls.Add(detail);right.Controls.Add(heading);right.Controls.Add(unlock);
  Controls.Add(right);Controls.Add(left);Controls.Add(status);Controls.Add(top);
  Shown+=async delegate{await RefreshKey(true);};
  scan.Click+=async delegate{await RefreshKey(true);};
  devices.SelectionChangeCommitted+=async delegate{await RefreshKey(false);};
  groups.SelectedIndexChanged+=delegate{Filter();};
  list.SelectedIndexChanged+=delegate{Display();};
  unlock.Click+=async delegate{
   var entry=Selected;if(entry==null||entry.action==null||busy)return;
   using(var pin=Ask(this,entry.group=="OATH"?"OATH-Passwort":entry.group=="FIDO"?"FIDO2-PIN":"PIV-PIN",entry.name)){if(pin==null)return;SetBusy(true);list.Enabled=groups.Enabled=false;
   status.Text="   Lese geschützte Daten · Falsche PINs können den Zugang sperren.";
   var result=await Task.Run(()=>Protected(entry.action,pin));
   entry.body=Section(entry.action,result);entry.state=result.status;
   list.SelectedItems[0].SubItems[2].Text=entry.state;
   list.Enabled=groups.Enabled=true;SetBusy(false);Display();Summary();}
  };
 }
 Entry Selected{get{return list.SelectedItems.Count==0?null:(Entry)list.SelectedItems[0].Tag;}}
 void Display(){
  var e=Selected;heading.Text=e==null?"":e.group+"   /   "+e.name;detail.Text=e==null?"":e.body;unlock.Visible=e!=null&&e.action!=null;
 }
 void AddRow(Entry e){
  if(groups.SelectedIndex>0&&groups.Text!=e.group)return;
  var row=new ListViewItem(new[]{e.group,e.name,e.state}){Tag=e,BackColor=list.Items.Count%2==0?Color.White:Color.WhiteSmoke};
  if(e.state.Contains("Key")||e.state.Contains("Zert."))row.ForeColor=teal;
  row.ToolTipText=e.name+"   "+e.state;list.Items.Add(row);if(list.Items.Count==1)row.Selected=true;
 }
 void Filter(){list.Items.Clear();Display();foreach(var e in entries)AddRow(e);}
 void SetBusy(bool value){busy=value;importButton.Enabled=!value&&device!=""&&entries.Count>0;custom.Enabled=!value&&entries.Count>0;scan.Enabled=devices.Enabled=unlock.Enabled=!busy;}
 void Summary(){
  status.Text="   "+entries.Count+" Einträge   •   "+entries.FindAll(e=>e.group=="Retired"&&e.state.StartsWith("Key")).Count+" Retired Keys erkannt     |     ↓ = abgelaufen     – = nicht gefunden     ? oder Offen = nicht ermittelbar";
 }
 async Task RefreshKey(bool detect){
  if(busy)return;SetBusy(true);entries.Clear();Filter();status.Text="   Suche YubiKeys …";
  try{
   device="";
   if(detect){
    string prev=devices.Text;devices.Items.Clear();
    var found=await Task.Run(()=>Read("list"));
    if(!found.ok||found.value==""){status.Text="   "+(found.ok?"Kein YubiKey gefunden.":found.error);return;}
    foreach(var line in Regex.Split(found.value,@"\r?\n"))devices.Items.Add(line);
    devices.SelectedIndex=Math.Max(0,devices.Items.IndexOf(prev));
   }
   var m=Regex.Match(devices.Text,@"Serial:\s*(\d+)");
   if(m.Success)device="-d "+m.Groups[1].Value+" ";
   else if(devices.Items.Count!=1){status.Text="   Bitte nur einen Key ohne Seriennummer anschließen.";return;}
   var data=await Authenticate();if(IsDisposed)return;using(var it=Scan(data).GetEnumerator()){
    while(await Task.Run(()=>it.MoveNext())){
     if(IsDisposed)return;
     var e=it.Current;entries.Add(e);AddRow(e);status.Text="   Lese Gerät …   "+entries.Count+"   •   "+e.group+"   "+e.name;
    }
   }
   Summary();
  }finally{SetBusy(false);}
 }
 [STAThread] static void Main(string[] args){
  if(!File.Exists(cli))foreach(string dir in Environment.GetEnvironmentVariable("PATH").Split(';')){
   if(Path.IsPathRooted(dir)&&File.Exists(Path.Combine(dir,"ykman.exe"))){cli=Path.Combine(dir,"ykman.exe");break;}
  }
  Application.EnableVisualStyles();
  if(args.Length==1&&args[0]=="--test"){
   var rows=new List<Entry>(Scan());
   Console.WriteLine(rows.Count+" entries");
   foreach(var e in rows)Console.WriteLine(e.group+" "+e.name+" "+e.state);
   return;
  }
  Application.Run(new Inspector());
 }
}
