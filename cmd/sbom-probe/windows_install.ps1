$env:PSModulePath = [IO.Path]::Combine($PSHOME,'Modules')
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Windows.Forms
try {
    $homeDir = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'Monitor SBOM'
    $registro = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\MonitorSBOMProbe'
    if ($env:SBOM_SETUP_ACTION -eq 'uninstall') {
        $task = Get-ScheduledTask -TaskName 'SBOM Probe' -TaskPath '\' -ErrorAction SilentlyContinue
        if ($task) {
            Stop-ScheduledTask -InputObject $task
            for ($i=0; $i -lt 30 -and (Get-ScheduledTask -TaskName 'SBOM Probe').State -eq 'Running'; $i++){Start-Sleep -Milliseconds 500}
            Unregister-ScheduledTask -InputObject $task -Confirm:$false
        }
        if (Test-Path $registro) { Remove-Item -LiteralPath $registro -Recurse -Force }
        # Stop-ScheduledTask no siempre termina el proceso: se detiene cualquier sonda que corra desde la carpeta de
        # instalación, menos este mismo desinstalador (que suele ser una de ellas, por UninstallString).
        $prefijo = $homeDir.TrimEnd('\') + '\'
        $propio = [int]$env:SBOM_SETUP_PID
        $vivas = @(Get-Process -Name 'sonda-*' -ErrorAction SilentlyContinue | Where-Object {
            $_.Id -ne $propio -and $_.Path -and $_.Path.StartsWith($prefijo, [StringComparison]::OrdinalIgnoreCase) })
        foreach ($p in $vivas) { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue }
        foreach ($p in $vivas) { $p.WaitForExit(10000) | Out-Null }
        if (Test-Path -LiteralPath $homeDir) {
            Get-ChildItem -LiteralPath $homeDir -Filter 'sonda-*.exe' | Where-Object FullName -ne $env:SBOM_SETUP_SOURCE |
                Remove-Item -Force -ErrorAction SilentlyContinue
        }
        # La configuración y las credenciales (llave y token, que son los mismos en todos los equipos del cliente) no
        # sirven para reinstalar, porque el instalador siempre inscribe con un equipo.sbom: se borran. Queda solo
        # state\, con la identidad del equipo, como en Linux y macOS.
        if (Test-Path -LiteralPath $homeDir) {
            Get-ChildItem -LiteralPath $homeDir -Force | Where-Object {
                $_.Name -in @('config.json','enroll.lock') -or $_.Name -like 'perfil-*' -or $_.Name -like '.enroll-*' -or $_.Name -like 'sonda.log*' } |
                Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
        }
        # Un programa no puede borrarse mientras corre: si el desinstalador es el ejecutable instalado, lo borra un
        # cmd aparte unos segundos después de que este proceso termine.
        if ($env:SBOM_SETUP_SOURCE.StartsWith($prefijo, [StringComparison]::OrdinalIgnoreCase)) {
            $cmd = Join-Path $env:SystemRoot 'System32\cmd.exe'
            Start-Process -FilePath $cmd -WindowStyle Hidden -ArgumentList ('/d /c ping -n 6 127.0.0.1 >nul & del /f /q "{0}"' -f $env:SBOM_SETUP_SOURCE)
        }
        Write-Output 'Sonda desinstalada. Se borraron la configuración y las credenciales; se conserva la identidad del equipo.'
        exit 0
    }
    $profileFile = $env:SBOM_SETUP_PROFILE
    if (!(Test-Path -LiteralPath $profileFile -PathType Leaf)) {
        $dialog = New-Object Windows.Forms.OpenFileDialog
        $dialog.Title = 'Seleccione el perfil privado de este equipo'
        $dialog.Filter = 'Perfil de sonda (*.sbom)|*.sbom'
        if ($dialog.ShowDialog() -ne 'OK') { exit 2 }
        $profileFile = $dialog.FileName
    }
    $admin = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
    $system = [Security.Principal.SecurityIdentifier]::new('S-1-5-18')
    # Program Files is administrator-owned. All credentials inherit the protected ACL.
    $homeDir = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'Monitor SBOM'
    $dir = [IO.Directory]::CreateDirectory($homeDir)
    if ($dir.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Ruta de instalación no válida.' }
    $acl = [Security.AccessControl.DirectorySecurity]::new()
    $acl.SetOwner($admin)
    $acl.SetAccessRuleProtection($true,$false)
    foreach ($sid in @($system,$admin)) {
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid,'FullControl','ContainerInherit,ObjectInherit','None','Allow'))
    }
    $dir.SetAccessControl($acl)
    $config = Join-Path $homeDir 'config.json'
    $legacy = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'SBOM Probe\config.json'
    if (!(Test-Path -LiteralPath $config) -and (Test-Path -LiteralPath $legacy)) { $config = $legacy }
    # Con 'Stop', PowerShell 5.1 corta en la primera línea de stderr de un programa: se lee con 'Continue' para
    # poder mostrar la causa que da la sonda (por ejemplo, que el equipo ya es de otro cliente).
    $ErrorActionPreference = 'Continue'
    $salida = @(& $env:SBOM_SETUP_SOURCE enroll -profile $profileFile -config $config 2>&1 | ForEach-Object { "$_" })
    $codigo = $LASTEXITCODE
    $ErrorActionPreference = 'Stop'
    if ($codigo -ne 0) {
        $causa = (($salida -join ' ') -replace '\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2} ', '').Trim()
        if ($causa -match 'otro cliente') { throw $causa }
        throw ('El perfil es inválido. Revise el cliente y los certificados. Detalle: ' + $causa)
    }
    # A new path lets the previous worker finish until the new executable is in place.
    $next = Join-Path $homeDir ('sonda-' + [guid]::NewGuid().ToString('N') + '.exe')
    Copy-Item -LiteralPath $env:SBOM_SETUP_SOURCE -Destination $next
    $action = New-ScheduledTaskAction -Execute $next -Argument ('run -watch -config "{0}" -log "{1}"' -f $config, (Join-Path $homeDir 'sonda.log')) -WorkingDirectory $homeDir
    $settings = New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -ExecutionTimeLimit ([TimeSpan]::Zero) -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)
    $name = 'SBOM Probe'
    $old = Get-ScheduledTask -TaskName $name -TaskPath '\' -ErrorAction SilentlyContinue
    if ($old -and $old.State -eq 'Running') {
        Stop-ScheduledTask -InputObject $old
        for ($i=0; $i -lt 30 -and (Get-ScheduledTask -TaskName $name).State -eq 'Running'; $i++){Start-Sleep -Milliseconds 500}
        if ((Get-ScheduledTask -TaskName $name).State -eq 'Running') { throw 'La sonda anterior sigue activa.' }
    }
    Register-ScheduledTask -TaskName $name -TaskPath '\' -Action $action -Trigger (New-ScheduledTaskTrigger -AtStartup) -Settings $settings -User 'SYSTEM' -RunLevel Highest -Force | Out-Null
    Start-ScheduledTask -TaskName $name
    New-Item -Path $registro -Force | Out-Null
    Set-ItemProperty $registro DisplayName 'Sonda Monitor SBOM'
    Set-ItemProperty $registro DisplayVersion ((& $next version) | Out-String).Trim()
    Set-ItemProperty $registro UninstallString ('"{0}" uninstall' -f $next)
    Set-ItemProperty $registro Publisher $env:SBOM_SETUP_PUBLISHER
    Set-ItemProperty $registro DisplayIcon $next
    Set-ItemProperty $registro InstallLocation $homeDir
    Set-ItemProperty $registro EstimatedSize ([int][Math]::Ceiling((Get-Item -LiteralPath $next).Length / 1KB)) -Type DWord
    Set-ItemProperty $registro NoModify 1 -Type DWord
    Set-ItemProperty $registro NoRepair 1 -Type DWord
    Get-ChildItem -LiteralPath $homeDir -Filter 'sonda-*.exe' | Where-Object FullName -ne $next | Remove-Item -Force -ErrorAction SilentlyContinue
    Write-Output 'Sonda instalada. El primer inventario se envía en segundo plano.'
    if ([Environment]::UserInteractive -and $env:SBOM_SETUP_QUIET -ne '1') { [void][Windows.Forms.MessageBox]::Show('Sonda instalada. El primer inventario se envía en segundo plano.','Monitor SBOM') }
} catch {
    [Console]::Error.WriteLine($_.Exception.Message)
    if ([Environment]::UserInteractive -and $env:SBOM_SETUP_QUIET -ne '1') { [void][Windows.Forms.MessageBox]::Show($_.Exception.Message,'Error de instalación') }
    exit 1
}
