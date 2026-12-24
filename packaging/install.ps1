# Installs ProveFire @VERSION@ on Windows:
#   irm https://github.com/Mrutyunjaya98Gouda/provefire/releases/download/v@VERSION@/install.ps1 | iex
# As administrator it installs for everybody, which a computer that is to be
# tested needs. Otherwise it installs only for you. It compares the download with
# the list of checksums of the same release.
& {
  $ErrorActionPreference = 'Stop'
  $ProgressPreference = 'SilentlyContinue' # it slows the download down
  $version = '@VERSION@'
  $from = if ($env:PROVEFIRE_FROM) { $env:PROVEFIRE_FROM } else { "https://github.com/Mrutyunjaya98Gouda/provefire/releases/download/v$version" }
  if (-not [Environment]::Is64BitOperatingSystem) { throw 'ProveFire needs a 64-bit Windows.' }
  [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

  $me = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
  if ($me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    $dir, $scope = (Join-Path $env:ProgramFiles 'ProveFire'), 'Machine'
  } else {
    $dir, $scope = (Join-Path $env:LOCALAPPDATA 'Programs\ProveFire'), 'User'
  }
  # The download goes next to its place, where only this account can write.
  New-Item -ItemType Directory -Force $dir | Out-Null
  $file, $new, $exe = "provefire-$version-windows-amd64.exe", (Join-Path $dir 'provefire.new'), (Join-Path $dir 'provefire.exe')
  try {
    Write-Host "Downloading $file"
    Invoke-WebRequest -UseBasicParsing "$from/$file" -OutFile $new
    $list = Invoke-WebRequest -UseBasicParsing "$from/SHA256SUMS"
    $text = if ($list.Content -is [byte[]]) { [Text.Encoding]::ASCII.GetString($list.Content) } else { $list.Content }
    $want = $text -split "`n" | ForEach-Object { $h, $n = $_.Trim() -split '\s+\*?', 2; if ($n -eq $file) { $h } }
    if (-not $want -or (Get-FileHash -Algorithm SHA256 $new).Hash -ne $want) { throw "The checksum of $file is wrong. Nothing was installed." }
    Move-Item -Force $new $exe
  } finally {
    Remove-Item -Force -ErrorAction SilentlyContinue $new
  }
  $got = & $exe version
  if ($got -ne $version) { throw "It is installed, but does not start." }

  # Read and written as it is, so that names such as %SystemRoot% stay in it.
  $key = if ($scope -eq 'Machine') { [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\CurrentControlSet\Control\Session Manager\Environment', $true) } else { [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey('Environment') }
  $path = [string]$key.GetValue('Path', '', 'DoNotExpandEnvironmentNames')
  if (($path -split ';') -notcontains $dir) {
    $key.SetValue('Path', ($path.TrimEnd(';') + ';' + $dir).TrimStart(';'), 'ExpandString')
    [Environment]::SetEnvironmentVariable('PROVEFIRE_TOLD', $null, 'User') # tells running programs that something changed
  }
  $key.Close()
  if (($env:Path -split ';') -notcontains $dir) { $env:Path += ";$dir" }
  Write-Host "ProveFire $version is installed. Start it with: provefire ui"
  if ($scope -eq 'Machine') { Write-Host 'An SSH service that already runs finds it only after a restart: Restart-Service sshd' }
  else { Write-Host 'It is installed for you only. A computer that is to be tested needs it for everybody: run this again as administrator there.' }
}
