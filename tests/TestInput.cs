using System;
using System.Runtime.InteropServices;
class Test {
 [DllImport("kernel32.dll")]static extern IntPtr CreateFile(string s,uint a,int b,IntPtr c,int d,int e,IntPtr f);
 [DllImport("kernel32.dll")]static extern bool SetConsoleMode(IntPtr h,int m);
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode,ExactSpelling=true)]static extern bool ReadConsoleW(IntPtr h,[Out] char[] buf,int n,out int count,IntPtr zero);
 static int Main(){var h=CreateFile("CONIN$",0xc0000000,3,IntPtr.Zero,3,0,IntPtr.Zero);SetConsoleMode(h,3);char[] buf=new char[60];int n;return ReadConsoleW(h,buf,60,out n,IntPtr.Zero)&&new string(buf,0,n).Trim()=="abc123"?0:1;}
}
