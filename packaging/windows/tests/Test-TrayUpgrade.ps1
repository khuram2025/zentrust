# Run real WinForms message loops with private registry and single-instance
# names. Optionally supply an archived ConnectClient.cs as the legacy UI.
param([string]$LegacySource)
$ErrorActionPreference='Stop'
$id=[Guid]::NewGuid().ToString('N')
$dir=Join-Path ([IO.Path]::GetTempPath()) "zt-upgrade-$id"
$testKey="SOFTWARE\ZenTrustUITest-$id"
$exe="$dir\ZenTrustConnect.exe"
$compiler="$env:windir\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
$current=Get-Content "$PSScriptRoot\..\ConnectClient.cs" -Raw -Encoding UTF8
$legacy=if($LegacySource){Get-Content $LegacySource -Raw -Encoding UTF8}else{
    $current.Replace('if(timer.Enabled && live','if(Read("Legacy")!="yes" && timer.Enabled && live')
}
function Build-TrayFixture($source,$version){
    $code=$source.Replace('Registry.LocalMachine','Registry.CurrentUser').Replace('SOFTWARE\ZenTrust\Connect',$testKey)
    $code=$code.Replace('Local\ZenTrust.Connect.Status',"Local\ZenTrust.Connect.Test.$id")
    $observer=@'
    ui.timer.Tick+=delegate{
        using(var key=Registry.CurrentUser.OpenSubKey(Key,true)){
            if(key.GetValue("Stop")!=null){Application.ExitThread();return;}
            if(key.GetValue("Modal")!=null && Application.OpenForms.Count==1){
                using(var dialog=new Form{Text="Upgrade test dialog"})
                using(var close=new System.Windows.Forms.Timer{Interval=100}){
                    close.Tick+=delegate{if(key.GetValue("Modal")==null || key.GetValue("Stop")!=null)dialog.Close();};
                    close.Start();key.SetValue("Shown","yes");dialog.ShowDialog(ui);
                }
            }
            foreach(Control c in ui.Controls)if(c.Text=="v"+BuildInfo.Version && ui.tray.Visible)
                key.SetValue("Observed",Process.GetCurrentProcess().Id+" "+c.Text+" "+ui.Visible);
        }
    };
    Application.Run(ctx);
'@
    $code=$code.Replace('Application.Run(ctx);',$observer)
    if($code.Contains('LocalMachine') -or !$code.Contains("Local\ZenTrust.Connect.Test.$id") -or
       !$code.Contains('key.SetValue("Observed"')){throw 'Unexpected fixture source'}
    [IO.File]::WriteAllText("$dir\Client.cs",$code+'static class BuildInfo {public const string Version="'+$version+'";}')
    $extra = @()
    if($source.Contains('sealed partial class ConnectClient')){$extra+=@("$PSScriptRoot\..\ConnectExperience.cs","$PSScriptRoot\..\ConnectPath.cs")}
    if($source.Contains("FillPeers(")){$extra+=("$PSScriptRoot\..\ConnectPeers.cs")}
    & $compiler /nologo /target:winexe /platform:x64 /codepage:65001 /r:System.Drawing.dll /r:System.Windows.Forms.dll /r:System.Web.Extensions.dll "/out:$dir\$version.exe" "$dir\Client.cs" @extra
    if($LASTEXITCODE){throw "Build failed for $version"}
}
function Set-TrayView($version){
    $key.SetValue('View',(@{status='Connected';network='0123456789abcdef';version=$version;time=[DateTimeOffset]::UtcNow.ToUnixTimeSeconds().ToString()}|ConvertTo-Json -Compress))
}
function Wait-TrayValue($name,$pattern){
    for($i=0;$i -lt 80;$i++){
        $value=$key.GetValue($name,'')
        if($value -like $pattern){return $value}
        Start-Sleep -Milliseconds 125
    }
    throw "Expected $pattern but saw $value"
}
function Test-TrayHandoff($version,$visible){
    foreach($name in 'Stop','Shown','Observed','Modal'){$key.DeleteValue($name,$false)}
    # Reproduce a long-running tray already several releases behind the service.
    $target=if($version -eq '0.0.40'){'0.0.49'}else{'0.0.50'}
    if($version -eq '0.0.40'){Set-TrayView '0.0.48'}else{Set-TrayView $version}
    Copy-Item "$dir\$version.exe" $exe
    $old=[Diagnostics.Process]::Start($exe,$(if($visible){''}else{'--tray'}))
    try{
        $observed=Wait-TrayValue 'Observed' "$($old.Id) v$version $visible"
        if($visible){
            $key.SetValue('Modal','yes')
            $null=Wait-TrayValue 'Shown' 'yes'
        }
        Move-Item $exe "$dir\previous.exe"
        Copy-Item "$dir\$target.exe" $exe
        Set-TrayView $target
        if($version -eq '0.0.40'){
            $command="--refresh-tray $($old.Id) "
            $wrong=[Diagnostics.Process]::Start($exe,$command+'1')
            if(!$wrong.WaitForExit(3000) -or $old.HasExited){throw 'Stale process identity accepted'}
            $helper=[Diagnostics.Process]::Start($exe,$command+$old.StartTime.ToFileTimeUtc())
        }
        if($visible){
            Start-Sleep -Milliseconds 1300
            if($old.HasExited){throw 'Interrupted modal dialog'}
            $key.DeleteValue('Modal')
        }
        if(!$old.WaitForExit(8000)){throw "Old tray did not exit for $version, visible=$visible"}
        $new=Wait-TrayValue 'Observed' "* v$target $visible"
        $running=@(Get-Process -Name ZenTrustConnect -ErrorAction SilentlyContinue|Where-Object {$_.Path -eq $exe})
        if($running.Count -ne 1 -or $running[0].Id -ne ($new -split ' ')[0]){throw 'Expected one replacement'}
        Write-Output "Passed $observed -> $new"
    }finally{
        $key.SetValue('Stop','yes')
        foreach($app in @(Get-Process -Name ZenTrustConnect -ErrorAction SilentlyContinue|Where-Object {$_.Path -in @($exe,"$dir\previous.exe")})){
            if(!$app.WaitForExit(5000)){throw 'Test tray failed to stop'}
        }
        [IO.File]::Delete($exe)
        [IO.File]::Delete("$dir\previous.exe")
    }
}
New-Item -ItemType Directory -Path $dir|Out-Null
$key=[Microsoft.Win32.Registry]::CurrentUser.CreateSubKey($testKey)
try{
    $key.SetValue('Legacy','yes')
    Build-TrayFixture $legacy '0.0.40'
    Build-TrayFixture $current '0.0.49'
    Build-TrayFixture $current '0.0.50'
    foreach($version in '0.0.40','0.0.49'){
        Test-TrayHandoff $version $false
        Test-TrayHandoff $version $true
    }
}finally{
    $key.Dispose()
    [Microsoft.Win32.Registry]::CurrentUser.DeleteSubKeyTree($testKey,$false)
    foreach($file in 'Client.cs','0.0.40.exe','0.0.49.exe','0.0.50.exe'){[IO.File]::Delete("$dir\$file")}
    [IO.Directory]::Delete($dir,$false)
}
