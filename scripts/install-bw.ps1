$ErrorActionPreference='Stop'
$archive=Join-Path $env:TEMP ("keyscope-"+[guid]::NewGuid()+".zip")
$target=Join-Path $env:LOCALAPPDATA 'KeyScope\bw-2026.11.2'
try {
    Invoke-WebRequest 'https://github.com/bitwarden/clients/releases/download/cli-v2026.11.2/bw-bit-windows-2026.11.2.zip' -OutFile $archive
    if ((Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash -ne '01badda1fdf7242dc76df6d059f44fca9be888133868a87cd8af2c21e6d6fd09') {throw 'Archiv-Prüfsumme falsch'}
    Expand-Archive -LiteralPath $archive -DestinationPath $target -Force
    if ((Get-FileHash -LiteralPath (Join-Path $target 'bw.exe')).Hash -ne '89CA70FDBB7FB7C7F2D6868C29FA1A25D1A1011248D5DF62F33FAD9753A1AD8C') {throw 'CLI-Prüfsumme falsch'}
} finally {
    if (Test-Path -LiteralPath $archive) {Remove-Item -LiteralPath $archive}
}
