Push-Location $PSScriptRoot
try {
$ErrorActionPreference="Stop"
. .\build.ps1
& $compiler /nologo /target:exe /platform:x64 /define:MOCK_TEST /main:ImportTests /out:bin\ImportTests.exe src\Inspector.cs src\KeePass.cs src\Bitwarden.cs /reference:System.Web.Extensions.dll tests\ImportTests.cs /reference:System.Xml.Linq.dll
if ($LASTEXITCODE) {throw "Test Build fehlgeschlagen"}
.\bin\ImportTests.exe
if ($LASTEXITCODE) {throw "Test fehlgeschlagen"}
} finally { Pop-Location }
