param(
    [string]$Output = (Join-Path (Split-Path -Parent $PSScriptRoot) 'taskbar-helper.exe')
)

$ErrorActionPreference = 'Stop'

$candidates = @(
    (Join-Path $env:SystemRoot 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'),
    (Join-Path $env:SystemRoot 'Microsoft.NET\Framework\v4.0.30319\csc.exe')
)
$csc = $candidates | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
if (-not $csc) {
    throw 'csc.exe was not found. Install the .NET Framework developer tools or compile tools\taskbar-helper.cs with a C# 5 compiler.'
}

$source = Join-Path $PSScriptRoot 'taskbar-helper.cs'
& $csc /nologo /target:winexe /optimize+ /platform:anycpu /codepage:65001 /out:$Output `
    /reference:System.dll /reference:System.Windows.Forms.dll /reference:System.Drawing.dll $source
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
Write-Output "wrote $Output"
