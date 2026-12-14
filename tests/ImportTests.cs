using System;
using System.IO;
using System.Xml.Linq;
using System.Collections.Generic;
using System.Security;
using System.Windows.Forms;
partial class Inspector {
 static bool mockVault=false;
 static string Pair(string k,string v){return new XElement("String",new XElement("Key",k),new XElement("Value",v)).ToString();}
 static void Check(bool success,string label){if(!success)throw new Exception(label);Console.WriteLine("OK "+label);}
 public static int TestMain(string[] args){
  if(args.Length>0){
   if(args[0]=="config"){Console.Write("https://test.invalid");return 0;}
   if(args[0]=="login"&&Environment.GetEnvironmentVariable("BW_PASSWORD")=="mockpass"&&!String.Join(" ",args).Contains("mockpass")){Console.Write("mocksessionmocksessionmocksession");return 0;}
   if(args[0]=="list"&&Environment.GetEnvironmentVariable("BW_SESSION")=="mocksessionmocksessionmocksession"){Console.Write(@"[{""name"":""Demo"",""login"":{""username"":""Alice"",""totp"":""JBSWY3DPEHPK3PXP""}}]");return 0;}
   if(args[0]=="logout"){File.WriteAllText(Path.Combine(Environment.GetEnvironmentVariable("BITWARDENCLI_APPDATA_DIR"),"mock.logout"),"ok");return 0;}
   if(args[0]!="oath"||args[2]!="import"||args[3]!="-")return 2;
   var doc=XDocument.Load(Console.OpenStandardInput());
   XNamespace ns=doc.Root.Name.Namespace;
   if(doc.Root.Element(ns+"KeyPackage").Element(ns+"Key").Element(ns+"Data").Element(ns+"Secret").Element(ns+"PlainValue").Value!="SGVsbG8h3q2+7w==")return 3;
   Console.WriteLine("accepted");return 0;
  }
  string seed="JBSWY3DPEHPK3PXP";
  string entry="<Entry>"+Pair("otp","otpauth://totp/Foo%3Aalice?secret="+seed+"&issuer=Foo&algorithm=SHA256&digits=8&period=60")+"</Entry>";
  string xml="<KeePassFile><Meta><RecycleBinUUID>trash</RecycleBinUUID></Meta><Root><Group><UUID>root</UUID>"+entry+entry+"<Group><UUID>trash</UUID>"+entry+"</Group><Entry>"+Pair("Title","Work")+Pair("UserName","Bob")+Pair("TimeOtp-Secret-Base32",seed)+Pair("TimeOtp-Algorithm","HMAC-SHA-1")+Pair("HmacOtp-Secret-Hex","48656c6c6f21deadbeef")+Pair("HmacOtp-Counter","43")+"<History>"+entry+"</History></Entry><Entry>"+Pair("TOTP Seed","invalid!")+Pair("Title","broken")+"</Entry></Group></Root></KeePassFile>";
  var ts=LoadTokens(new MemoryStream(utf.GetBytes(xml)));
  Check(ts.Count==5,"history and recycle bin");
  Check(ts[0].Id=="60/Foo:alice"&&ts[0].digits==8&&ts[0].hash=="SHA256","URI");
  Check(ts[2].Id=="Work:Bob"&&ts[2].problem==""&&ts[2].hash=="SHA1","native KeePass");
  Check(ts[3].counter==43&&ts[3].type=="hotp"&&utf.GetString(ts[3].Package()).Contains("43</PlainValue>"),"HOTP");
  Check(ts[4].problem!="","invalid");
  Mark(ts,new HashSet<string>{"Work:Bob"});
  Check(ts[0].problem==""&&ts[1].problem!=""&&ts[2].problem!=""&&ts[3].problem!="","duplicates");
  var vault=FromVault(@"[{""name"":""Demo"",""login"":{""username"":""Alice"",""totp"":""JBSWY3DPEHPK3PXP""}},{""name"":""Other"",""login"":{""totp"":""otpauth://totp/App:bob?secret=JBSWY3DPEHPK3PXP&digits=8""}},{""name"":""Trash"",""deletedDate"":""test"",""login"":{""totp"":""ABC""}},{""name"":""no OTP"",""login"":{""password"":""test""}}]");
  Check(vault.Count==2&&vault[0].Id=="Demo:Alice"&&vault[1].Id=="App:bob"&&vault[1].digits==8,"Bitwarden raw / URI / deleted / non-OTP");
  Check(Server("https://vault.bitwarden.eu/")=="https://vault.bitwarden.eu","server normalization");
  if(File.Exists(bwPath)){
   CheckBw();var profile=Path.Combine(bwRoot,"test-"+Guid.NewGuid().ToString("N"));Directory.CreateDirectory(profile);
   try{Bw(profile,"config server https://vault.bitwarden.eu");Check(Server(Bw(profile,"config server"))=="https://vault.bitwarden.eu","isolated CLI config");}finally{Directory.Delete(profile,true);}
  }
#if MOCK_TEST
  mockVault=true;
  Check(ReadVault("https://test.invalid","user@example.invalid","mockpass","",0)[0].Id=="Demo:Alice","mock login and OTP retrieval");
#endif
  cli=Application.ExecutablePath;
  var cmd="oath accounts import -";
  Check(Read(cmd,null,false,ts[0].Package()).value=="accepted","PSKC stdin mock");
  using(var pass=new SecureString()){pass.AppendChar('x');Check(Read(cmd,pass,false,ts[0].Package()).value=="accepted","PSKC PinHost mock");}
  return 0;
 }
}
class ImportTests{[STAThread]static int Main(string[] args){return Inspector.TestMain(args);}}
