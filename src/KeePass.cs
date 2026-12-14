using System;
using System.IO;
using System.Xml;
using System.Xml.Linq;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using System.Collections.Generic;
using System.Drawing;
using System.Windows.Forms;
using System.Threading.Tasks;
using System.Security;

partial class Inspector {
 sealed class Token {
  internal string name="",issuer="",type="totp",hash="SHA1",problem="";
  internal int digits=6,period=30;
  internal uint counter;
  internal byte[] key;
  internal string Id {get{return (type=="totp"&&period!=30?period+"/":"")+(issuer==""?"":issuer+":")+name;}}
  internal string Format {get{return type.ToUpperInvariant()+" · "+hash+" · "+digits+" · "+(type=="hotp"?"#"+counter:period+" s");}}
  internal byte[] Package(){
   XNamespace ns="urn:ietf:params:xml:ns:keyprov:pskc";
   var k=new XElement(ns+"Key",new XAttribute("Id",name),new XAttribute("Algorithm",ns.NamespaceName+":"+type),
    issuer==""?null:new XElement(ns+"Issuer",issuer),
    new XElement(ns+"AlgorithmParameters",new XElement(ns+"Suite","HMAC-"+hash),
     new XElement(ns+"ResponseFormat",new XAttribute("Length",digits),new XAttribute("Encoding","DECIMAL"))),
    new XElement(ns+"Data",new XElement(ns+"Secret",new XElement(ns+"PlainValue",Convert.ToBase64String(key))),
     new XElement(ns+(type=="hotp"?"Counter":"TimeInterval"),new XElement(ns+"PlainValue",type=="hotp"?counter.ToString():period.ToString()))));
   return utf.GetBytes(new XElement(ns+"KeyContainer",new XAttribute("Version","1.0"),new XElement(ns+"KeyPackage",k)).ToString(SaveOptions.DisableFormatting));
  }
 }
 static byte[] Base32(string s){
  var bytes=new List<byte>();int acc=0,bits=0;
  foreach(char ch in Regex.Replace(s,@"\s","").TrimEnd('=').ToUpperInvariant()){
   int v="ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".IndexOf(ch);if(v<0)throw new FormatException();
   acc=(acc<<5)|v;bits+=5;
   if(bits>=8){bits-=8;bytes.Add((byte)(acc>>bits));acc&=(1<<bits)-1;}
  }
  if(bits>=5||acc!=0)throw new FormatException();
  return bytes.ToArray();
 }
 static string Field(Dictionary<string,string> f,string k,string fallback=""){
  string v;return f.TryGetValue(k,out v)&&v.Length>0?v:fallback;
 }
 static Token ParseToken(Dictionary<string,string> f,string prefix,string value){
  var t=new Token{issuer=Field(f,"Title").Trim(),name=Field(f,"UserName").Trim()};
  if(t.name==""){t.name=t.issuer;t.issuer="";}
  try{
   string algo="SHA1",digits="6",period="30",counter="0";
   if(value.StartsWith("otpauth://",StringComparison.OrdinalIgnoreCase)){
    var uri=new Uri(value);t.type=uri.Host;
    if(t.type!="totp"&&t.type!="hotp")throw new FormatException();
    var q=new Dictionary<string,string>(StringComparer.OrdinalIgnoreCase);
    foreach(var field in uri.Query.TrimStart('?').Split('&')){
     var kv=field.Split(new[]{'='},2);if(kv.Length==2)q.Add(kv[0],Uri.UnescapeDataString(kv[1]));
    }
    var parts=Uri.UnescapeDataString(uri.AbsolutePath.TrimStart('/')).Split(new[]{':'},2);
    t.issuer=Field(q,"issuer",parts.Length==2?parts[0]:"").Trim();
    if(parts.Last().Trim()!="")t.name=parts.Last().Trim();
    t.key=Base32(q["secret"]);algo=Field(q,"algorithm","SHA1");digits=Field(q,"digits","6");
    period=Field(q,"period","30");if(t.type=="hotp")counter=q["counter"];
    if(Field(q,"encoder")!="")throw new FormatException();
   }else if(prefix=="TimeOtp"||prefix=="HmacOtp"){
    t.type=prefix=="TimeOtp"?"totp":"hotp";
    string k=prefix+"-Secret";
    if(Field(f,k+"-Base32")!="")t.key=Base32(f[k+"-Base32"]);
    else if(Field(f,k+"-Base64")!="")t.key=Convert.FromBase64String(f[k+"-Base64"]);
    else if(Field(f,k+"-Hex")!=""){
     var hex=Regex.Replace(f[k+"-Hex"],@"\s","");if(hex.Length%2!=0)throw new FormatException();
     t.key=Enumerable.Range(0,hex.Length/2).Select(i=>Convert.ToByte(hex.Substring(2*i,2),16)).ToArray();
    }else t.key=utf.GetBytes(f[k]);
    algo=Field(f,prefix+"-Algorithm",algo);digits=Field(f,prefix+"-Length",digits);
    period=Field(f,prefix+"-Period",period);counter=Field(f,prefix+"-Counter",counter);
   }else{
    t.key=Base32(value);
    var settings=Field(f,"TOTP Settings","30;6").Split(';');period=settings[0];digits=settings[1];
   }
   t.hash=Regex.Replace(algo.ToUpperInvariant().Replace("-",""),"^HMAC","");
   t.digits=int.Parse(digits);t.period=int.Parse(period);t.counter=uint.Parse(counter);
   if(!Regex.IsMatch(t.hash,"^SHA(1|256|512)$")||t.digits<6||t.digits>8||t.period<1||t.period>255||t.key.Length<1||t.key.Length>64)
    t.problem="Parameter nicht unterstützt";
   if(t.name==""||utf.GetByteCount(t.Id)>64||Regex.IsMatch(t.Id,@"[\p{Cc}]")||t.Id.StartsWith("_hidden:"))t.problem="Kontoname prüfen (max. 64 Byte)";
  }catch(Exception){t.problem="OTP-Daten ungültig oder geschützt";}
  return t;
 }
 static List<Token> LoadTokens(Stream input){
  var tokens=new List<Token>();
  using(var reader=XmlReader.Create(input,new XmlReaderSettings{DtdProcessing=DtdProcessing.Prohibit,XmlResolver=null,MaxCharactersInDocument=268435456})){
   string bin=null;var groups=new Stack<string>();
   while(reader.Read()){
    if(reader.NodeType==XmlNodeType.EndElement&&reader.Name=="Group"&&groups.Count>0)groups.Pop();
    if(reader.NodeType!=XmlNodeType.Element)continue;
    if(reader.Name=="RecycleBinUUID"){using(var sub=reader.ReadSubtree())bin=XElement.Load(sub).Value;}
    else if(reader.Name=="Group"&&!reader.IsEmptyElement)groups.Push("");
    else if(reader.Name=="UUID"&&groups.Count>0&&groups.Peek()==""){
     using(var sub=reader.ReadSubtree()){groups.Pop();groups.Push(XElement.Load(sub).Value);}
    }else if(reader.Name=="Entry"){
     using(var sub=reader.ReadSubtree()){
      if(groups.Count==0||groups.Contains(bin))continue;
      var f=new Dictionary<string,string>(StringComparer.OrdinalIgnoreCase);
      while(sub.Read()){
       if(sub.NodeType!=XmlNodeType.Element||sub.Depth!=1||sub.Name!="String")continue;
       using(var pair=sub.ReadSubtree()){
        var x=XElement.Load(pair);var k=(string)x.Element("Key")??"";
        if(Regex.IsMatch(k,@"^(Title|UserName|otp|TOTP|TOTP Seed|TOTP Settings|TimeOtp-.+|HmacOtp-.+)$",RegexOptions.IgnoreCase))
         f[k]=(string)x.Element("Value")??"";
       }
      }
      foreach(string p in new[]{"TimeOtp","HmacOtp"})if(f.Keys.Any(k=>k.StartsWith(p+"-Secret",StringComparison.OrdinalIgnoreCase)&&f[k]!=""))tokens.Add(ParseToken(f,p,""));
      foreach(string k in new[]{"otp","TOTP","TOTP Seed"})if(Field(f,k)!="")tokens.Add(ParseToken(f,k,f[k].Trim()));
     }
    }
   }
  }
  return tokens;
 }
 Button importButton=new Button{Enabled=false};
 static HashSet<string> Existing(SecureString pass){
  var result=Read("oath accounts list -H",pass);
  if(!result.ok)throw new IOException();
  return new HashSet<string>(Regex.Split(result.value,@"\r?\n").Select(s=>s.Trim()),StringComparer.OrdinalIgnoreCase);
 }
 static void Mark(List<Token> tokens,HashSet<string> existing){
  var names=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
  foreach(var t in tokens)if(t.problem==""){
   if(existing.Contains(t.Id))t.problem="Bereits auf dem Key";
   else if(!names.Add(t.Id))t.problem="Doppelter Name in XML";
  }
 }
 async Task ImportXml(bool bitwarden=false){
  if(busy||!Regex.IsMatch(device,@"^-d [0-9]+ $"))return;
  using(var picker=new OpenFileDialog{Title="KeePass-XML lokal öffnen",Filter="KeePass XML|*.xml",RestoreDirectory=true}){
   if(!bitwarden&&picker.ShowDialog(this)!=DialogResult.OK)return;
   SetBusy(true);
   var tokens=new List<Token>();SecureString pass=null;
   try{
    if(bitwarden){tokens=await BitwardenLogin();if(tokens==null){tokens=new List<Token>();return;}}else{
    status.Text="   Prüfe KeePass-Export …";
    try{tokens=await Task.Run(()=>{using(var input=File.OpenRead(picker.FileName))return LoadTokens(input);});}
    catch(Exception){MessageBox.Show(this,"XML konnte nicht gelesen werden. Bitte einen unverschlüsselten KeePass-2-XML-Export wählen.");return;}
    }
    if(tokens.Count==0){MessageBox.Show(this,"Keine OTP-Einträge gefunden.");return;}
    var info=await Task.Run(()=>Read("oath info"));
    if(!info.ok)throw new IOException();
    if(!Regex.IsMatch(info.value,@"Password protection:\s*disabled",RegexOptions.IgnoreCase)){
     pass=Ask(this,"OATH-Passwort","Kontoliste prüfen und ausgewählte Einträge importieren");
     if(pass==null)return;
    }
    Mark(tokens,await Task.Run(()=>Existing(pass)));
    using(var dialog=new Form{Text=(bitwarden?"Bitwarden":"KeePass")+" → YubiKey OATH",Font=Font,ClientSize=new Size(880,560),MinimumSize=new Size(850,460),StartPosition=FormStartPosition.CenterParent}){
     var title=new Label{Dock=DockStyle.Top,Height=75,Padding=new Padding(14,12,0,0),Text=devices.Text+"\nNur neue Konten auswählen. HOTP-Zähler werden zwischen Geräten nicht synchronisiert."};
     var grid=new ListView{Dock=DockStyle.Fill,View=View.Details,FullRowSelect=true,CheckBoxes=true,HideSelection=false};
     grid.Columns.Add("Anbieter / Konto",350);grid.Columns.Add("Typ · Hash · Stellen · Intervall",255);grid.Columns.Add("Status",245);
     var bar=new Panel{Dock=DockStyle.Bottom,Height=90};
     var all=new CheckBox{Text="Alle neuen",Bounds=new Rectangle(16,7,130,32)};
     var touch=new CheckBox{Text="Berührung für jeden Code verlangen",Bounds=new Rectangle(160,7,360,32)};
     var go=new Button{Bounds=new Rectangle(610,15,205,47)};
     Style(go,"Importieren");
     var note=new Label{Bounds=new Rectangle(16,45,590,40)};
     bar.Controls.AddRange(new Control[]{all,touch,go,note});
     dialog.Controls.Add(grid);dialog.Controls.Add(title);dialog.Controls.Add(bar);
     foreach(var t in tokens){
      var row=new ListViewItem(new[]{t.Id,t.Format,t.problem==""?"Neu":t.problem}){Tag=t,Checked=t.problem=="",ForeColor=t.problem==""?teal:Color.DimGray};
      grid.Items.Add(row);
     }
     all.Checked=true;
     Action update=delegate{go.Enabled=grid.CheckedItems.Count>0;go.Text=grid.CheckedItems.Count+" importieren";note.Text=tokens.Count+" gefunden · "+tokens.Count(t=>t.problem!="")+" übersprungen";};
     grid.ItemCheck+=delegate(object sender,ItemCheckEventArgs e){if(((Token)grid.Items[e.Index].Tag).problem!="")e.NewValue=CheckState.Unchecked;};
     grid.ItemChecked+=delegate{update();};
     all.CheckedChanged+=delegate{foreach(ListViewItem row in grid.Items)row.Checked=all.Checked&&((Token)row.Tag).problem=="";};
     update();
     bool writing=false;
     dialog.FormClosing+=delegate(object sender,FormClosingEventArgs e){if(writing)e.Cancel=true;};
     go.Click+=async delegate{
      if(!grid.Enabled){dialog.Close();return;}
      var selected=grid.CheckedItems.Cast<ListViewItem>().ToArray();
      if(MessageBox.Show(dialog,selected.Length+" OTP-Konten auf diesen YubiKey schreiben?\n\n"+devices.Text+"\n\nVorhandene Namen werden übersprungen. Bereits geschriebene Konten bleiben bei einem Abbruch erhalten.","Import bestätigen",MessageBoxButtons.YesNo,MessageBoxIcon.Question,MessageBoxDefaultButton.Button2)!=DialogResult.Yes)return;
      writing=true;grid.Enabled=all.Enabled=touch.Enabled=go.Enabled=false;
      int done=0;bool failed=false;
      string cmd="oath accounts import "+(touch.Checked?"--touch ":"")+"-";
      foreach(var row in selected){
       var t=(Token)row.Tag;
       row.EnsureVisible();note.Text="Prüfe "+t.Id;
       try{
        string outcome=await Task.Run(()=>{
         if(Existing(pass).Contains(t.Id))return "Bereits vorhanden";
         var xml=t.Package();
         try{
          var result=Read(cmd,pass,false,xml);
          if(!result.ok||!Existing(pass).Contains(t.Id))throw new IOException();
          return "Importiert";
         }finally{Array.Clear(xml,0,xml.Length);}
        });
        row.SubItems[2].Text=outcome;if(outcome=="Importiert")done++;
       }catch(Exception){failed=true;row.SubItems[2].Text="Fehler · Bestand prüfen";row.ForeColor=Color.Firebrick;break;}
      }
      go.Text="Schließen";
      note.Text=done+" bestätigt. "+(failed?"Gestoppt. Verbindung, OATH-Zugang und freien Speicher prüfen.":"Import beendet.");
      var entry=entries.Find(e=>e.group=="OATH"&&e.name=="TOTP & HOTP");
      if(entry!=null){
       entry.body="Nach Import bitte neu einlesen.";entry.state="Aktualisieren";
       if(!failed){
        var result=await Task.Run(()=>Read(entry.action,pass));
        entry.body=Section(entry.action,result);entry.state=result.status;
       }
       Filter();
      }
      writing=false;go.Enabled=true;
     };
     dialog.ShowDialog(this);
    }
   }catch(Exception){MessageBox.Show(this,"OATH-Konten konnten nicht geprüft werden. Verbindung und OATH-Passwort prüfen.");}
   finally{if(pass!=null)pass.Dispose();foreach(var token in tokens)if(token.key!=null)Array.Clear(token.key,0,token.key.Length);SetBusy(false);Summary();}
  }
 }
}
