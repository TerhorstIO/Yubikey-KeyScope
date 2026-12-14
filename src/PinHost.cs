using System;
using System.IO;
using System.Diagnostics;
using System.Threading;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
class PinHost{
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode)] static extern SafeFileHandle CreateFile(string name,uint access,uint share,IntPtr security,uint mode,uint flags,IntPtr template);
 [DllImport("kernel32.dll")] static extern bool GetConsoleMode(SafeFileHandle h,out uint mode);
 [StructLayout(LayoutKind.Explicit,Size=20)] struct Key {
  [FieldOffset(0)]public short type;
  [FieldOffset(4)]public int down;
  [FieldOffset(8)]public short repeat;
  [FieldOffset(10)]public short code;
  [FieldOffset(14)]public ushort ch;
 }
 [DllImport("kernel32.dll")] static extern bool WriteConsoleInputW(SafeFileHandle h,Key[] data,uint length,out uint written);
 static int Main(string[] args){
  using(var h=CreateFile("CONIN$",0xc0000000,3,IntPtr.Zero,3,0,IntPtr.Zero)){
   uint mode;
   if(!GetConsoleMode(h,out mode)||(mode&4)==0)return 21;
   var start=new ProcessStartInfo(args[0],args[1]){UseShellExecute=false,RedirectStandardInput=true,RedirectStandardError=true,RedirectStandardOutput=true};
   using(var p=Process.Start(start)){
    var output=p.StandardOutput.BaseStream.CopyToAsync(Console.OpenStandardOutput());
    var error=p.StandardError.BaseStream.CopyToAsync(Console.OpenStandardError());
    using(var input=new BinaryReader(Console.OpenStandardInput())){
    int n=input.ReadInt32();
    if(n<0){if(n< -16384){p.Kill();return 25;}var payload=input.ReadBytes(-n);try{p.StandardInput.BaseStream.Write(payload,0,payload.Length);}finally{Array.Clear(payload,0,payload.Length);}n=input.ReadInt32();}
    p.StandardInput.Close();
    bool sent=false;
    for(int i=0;i<600&&!p.WaitForExit(20);i++){
     if(sent||!GetConsoleMode(h,out mode)||(mode&4)!=0)continue;
     sent=true;
     {
      if(n<1||n>255){p.Kill();return 22;}
      var keys=new Key[n+1];
      try{
       for(int j=0;j<=n;j++)keys[j]=new Key{type=1,down=1,repeat=1,code=(short)(j==n?13:0),ch=j==n?(ushort)13:input.ReadUInt16()};
       uint count;
       if(!WriteConsoleInputW(h,keys,(uint)keys.Length,out count)||count!=keys.Length){p.Kill();return 23;}
      }finally{Array.Clear(keys,0,keys.Length);}
     }
    }
    if(!p.HasExited){p.Kill();return 24;}
    output.Wait();error.Wait();return p.ExitCode;}
   }
  }
 }
}
