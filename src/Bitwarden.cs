using System;
using System.IO;
using System.Drawing;
using System.Diagnostics;
using System.Web.Script.Serialization;
using System.Collections.Generic;
using System.Text.RegularExpressions;
using System.Security.Cryptography;
using System.Threading.Tasks;
using System.Windows.Forms;

partial class Inspector {
 class BwLogin {public string username{get;set;}public string totp{get;set;}}
 class BwItem {public string name{get;set;}public BwLogin login{get;set;}public string deletedDate{get;set;}public string archivedDate{get;set;}public bool edit{get;set;}public string organizationId{get;set;}public bool viewPassword{get;set;}}
 static List<Token> FromVault(string json){
  var result=new List<Token>();
  var items=new JavaScriptSerializer{MaxJsonLength=134217728,RecursionLimit=80}.Deserialize<BwItem[]>(json);
  foreach(var item in items){
   if(item==null||item.login==null||item.deletedDate!=null||item.archivedDate!=null||String.IsNullOrWhiteSpace(item.login.totp))continue;
   if(item.organizationId!=null&&!item.viewPassword)continue;
   var f=new Dictionary<string,string>{{"Title",item.name??""},{"UserName",item.login.username??""}};
   var value=item.login.totp.Trim();
   var token=ParseToken(f,"otp",value);
   if(value.StartsWith("steam://",StringComparison.OrdinalIgnoreCase))token.problem="Steam nicht unterstützt";
   result.Add(token);
  }
  return result;
 }
 static readonly string bwRoot=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"KeyScope");
 static readonly string bwPath=Path.Combine(bwRoot,"bw-2026.11.2","bw.exe");
 static void CheckBw(){
  using(var sha=SHA256.Create())using(var file=File.OpenRead(bwPath))
   if(BitConverter.ToString(sha.ComputeHash(file)).Replace("-","")!="89CA70FDBB7FB7C7F2D6868C29FA1A25D1A1011248D5DF62F33FAD9753A1AD8C")throw new InvalidDataException();
 }
 static string Bw(string dir,string args,string session=null,string password=null){
  string binary=bwPath;
#if MOCK_TEST
  if(mockVault)binary=Application.ExecutablePath;
#endif
  var start=new ProcessStartInfo(binary,args+" --nointeraction --raw"){UseShellExecute=false,CreateNoWindow=true,RedirectStandardInput=true,RedirectStandardOutput=true,RedirectStandardError=true,StandardOutputEncoding=utf,StandardErrorEncoding=utf,WorkingDirectory=dir};
  foreach(string key in new[]{"BW_SESSION","BW_CLIENTID","BW_CLIENTSECRET","BW_PASSWORD","BW_SERVER","NODE_OPTIONS","NODE_TLS_REJECT_UNAUTHORIZED","BW_NOINTERACTION"})start.EnvironmentVariables.Remove(key);
  start.EnvironmentVariables["BITWARDENCLI_APPDATA_DIR"]=dir;
  if(password!=null)start.EnvironmentVariables["BW_PASSWORD"]=password;
  if(session!=null)start.EnvironmentVariables["BW_SESSION"]=session;
  using(var p=Process.Start(start)){
   p.StandardInput.Close();
   var output=p.StandardOutput.ReadToEndAsync();var errors=p.StandardError.ReadToEndAsync();
   if(!p.WaitForExit(90000)){p.Kill();throw new TimeoutException();}
   if(p.ExitCode!=0)throw new IOException();
   errors.Wait();return output.Result.Trim();
  }
 }
 static string Server(string text){
  Uri uri;
  if(!Uri.TryCreate(text.Trim(),UriKind.Absolute,out uri)||uri.Scheme!="https"||uri.UserInfo!=""||uri.Query!=""||uri.Fragment!=""||uri.Host==""||uri.IsLoopback)throw new FormatException();
  return uri.AbsoluteUri.TrimEnd('/');
 }
 static List<Token> ReadVault(string server,string email,string password,string code,int method){
  string dir=Path.Combine(bwRoot,"session-"+Guid.NewGuid().ToString("N"));
  Directory.CreateDirectory(dir);
  try{
   Bw(dir,"config server \""+server+"\"");
   if(!String.Equals(Server(Bw(dir,"config server")),server,StringComparison.Ordinal))throw new IOException();
   string args="login \""+email+"\" --passwordenv BW_PASSWORD";
   if(code!="")args+=" --method "+method+" --code "+code;
   string session=Bw(dir,args,null,password);
   if(!Regex.IsMatch(session,@"^[A-Za-z0-9+/=]{20,}$"))throw new IOException();
   return FromVault(Bw(dir,"list items",session));
  }finally{
   try{Bw(dir,"logout");}catch(Exception){}
   try{Directory.Delete(dir,true);}catch(Exception){throw new UnauthorizedAccessException("Profil");}
  }
 }
 async Task<List<Token>> BitwardenLogin(){
  try{await Task.Run(()=>CheckBw());}catch(Exception){MessageBox.Show(this,"Bitwarden CLI fehlt oder Prüfsumme falsch. Bitte install-bw.ps1 ausführen.");return null;}
  using(var form=new Form{Text="Bitwarden · Einmalige Anmeldung",ClientSize=new Size(525,470),Font=Font,StartPosition=FormStartPosition.CenterParent,FormBorderStyle=FormBorderStyle.FixedDialog,MaximizeBox=false,MinimizeBox=false}){
   var server=new ComboBox{Bounds=new Rectangle(22,40,480,32),Text="https://vault.bitwarden.eu"};
   server.Items.AddRange(new object[]{"https://vault.bitwarden.eu","https://vault.bitwarden.com"});
   var email=new TextBox{Bounds=new Rectangle(22,108,480,32)};
   var password=new TextBox{Bounds=new Rectangle(22,175,480,32),UseSystemPasswordChar=true,MaxLength=1000};
   var method=new ComboBox{Bounds=new Rectangle(22,241,247,32),DropDownStyle=ComboBoxStyle.DropDownList};
   method.Items.AddRange(new object[]{"Keine Code-Eingabe","Authenticator (TOTP)","E-Mail-Code"});method.SelectedIndex=0;
   var code=new TextBox{Bounds=new Rectangle(281,241,221,32),MaxLength=8,Enabled=false,UseSystemPasswordChar=true};
   method.SelectedIndexChanged+=delegate{code.Enabled=method.SelectedIndex>0;code.Clear();};
   var notice=new Label{Bounds=new Rectangle(22,288,480,78),Text="Server vor der Anmeldung prüfen. Die CLI liest die aktiven Tresoreinträge lokal ein. Nur OTP-Konten erscheinen in der Vorschau. Ein 2FA-Code ist kurz als CLI-Argument sichtbar."};
   var statusLabel=new Label{Bounds=new Rectangle(22,370,480,40),ForeColor=Color.Firebrick};
   var go=new Button{Bounds=new Rectangle(22,415,480,40)};Style(go,"Anmelden und OTP-Konten prüfen");
   int i=0;
   foreach(string caption in new[]{"Server-URL · HTTPS","E-Mail-Adresse","Master-Passwort","Zweiter Faktor · optional"})form.Controls.Add(new Label{Text=caption,Bounds=new Rectangle(22,14+67*i++,480,24)});
   form.Controls.AddRange(new Control[]{server,email,password,method,code,notice,statusLabel,go});form.AcceptButton=go;
   List<Token> found=null;bool running=false;
   form.FormClosing+=delegate(object sender,FormClosingEventArgs e){if(running)e.Cancel=true;};
   go.Click+=async delegate{
    string url;
    try{url=Server(server.Text);}catch{statusLabel.Text="Eine gültige HTTPS-Serveradresse eingeben.";return;}
    string user=email.Text.Trim(),otp=code.Text;int mode=method.SelectedIndex-1;
    if(!Regex.IsMatch(user,@"^[^\s""\\@]+@[^\s""\\@]+$")||user.StartsWith("-")||password.TextLength==0||(mode>=0&&!Regex.IsMatch(otp,@"^[0-9]{6,8}$"))){statusLabel.Text="E-Mail, Passwort und ggf. Code prüfen.";return;}
    if(url!="https://vault.bitwarden.eu"&&url!="https://vault.bitwarden.com"&&MessageBox.Show(form,"Diesem Server für die Bitwarden-Anmeldung vertrauen?\n\n"+url,"Eigener Server",MessageBoxButtons.YesNo,MessageBoxIcon.Warning,MessageBoxDefaultButton.Button2)!=DialogResult.Yes)return;
    string pw=password.Text;password.Clear();code.Clear();
    running=true;go.Enabled=server.Enabled=email.Enabled=password.Enabled=method.Enabled=code.Enabled=false;
    statusLabel.Text="Anmeldung und Abruf laufen …";
    try{found=await Task.Run(()=>ReadVault(url,user,pw,otp,mode));}
    catch(UnauthorizedAccessException){statusLabel.Text="Temporäres CLI-Profil konnte nicht gelöscht werden. Lokalen KeyScope-Ordner prüfen.";}
    catch(Exception){statusLabel.Text="Abruf fehlgeschlagen. Server, Zugangsdaten, 2FA und ggf. Gerätefreigabe prüfen.";}
    finally{pw=null;otp=null;running=false;go.Enabled=server.Enabled=email.Enabled=password.Enabled=method.Enabled=true;code.Enabled=mode>=0;}
    if(found!=null)form.Close();
   };
   form.ShowDialog(this);password.Clear();code.Clear();return found;
  }
 }
}
