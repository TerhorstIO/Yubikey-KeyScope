Push-Location $PSScriptRoot
try {
New-Item -ItemType Directory -Force -Path bin | Out-Null
$compiler = "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
& $compiler /nologo /target:winexe /platform:x64 /out:bin\KeyScope.exe src\Inspector.cs src\KeePass.cs src\Bitwarden.cs /reference:System.Web.Extensions.dll /reference:System.Xml.Linq.dll
if ($LASTEXITCODE) {throw "Build fehlgeschlagen"}
& $compiler /nologo /target:exe /platform:x64 /out:bin\PinHost.exe src\PinHost.cs
if ($LASTEXITCODE) {throw "PinHost Build fehlgeschlagen"}
} finally { Pop-Location }
