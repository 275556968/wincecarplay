$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot
Add-Type -AssemblyName System.Speech
$s = [System.Speech.Synthesis.SpeechSynthesizer]::new()
try {
    $s.SelectVoice('Microsoft Huihui Desktop')
    $s.Rate=1
    $words=@('声音测试','左声道','右声道','左右一起')
    $null=New-Item -Force -ItemType Directory -Path .build
    for ($i=0; $i -lt $words.Count; $i++) {
        $s.SetOutputToWaveFile((Join-Path $PSScriptRoot ".build\voice$i.wav"))
        $s.Speak($words[$i])
        $s.SetOutputToNull()
    }
} finally { $s.Dispose() }
python make_audio.py
if ($LASTEXITCODE) { throw "Audio generation failed" }
