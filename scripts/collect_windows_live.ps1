param(
    [Parameter()]
    [string]$OutputFile
)

$ErrorActionPreference = 'Stop'

function Assert-NoReparsePoints {
    param(
        [Parameter(Mandatory)]
        [string]$Path
    )

    $currentPath = [System.IO.Path]::GetFullPath($Path)
    while (-not [string]::IsNullOrWhiteSpace($currentPath)) {
        $attributes = $null
        try {
            $attributes = [System.IO.File]::GetAttributes($currentPath)
        }
        catch [System.IO.FileNotFoundException] {
        }
        catch [System.IO.DirectoryNotFoundException] {
        }

        if ($null -ne $attributes -and
            ($attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "Symbolic links and junctions are not allowed in collection paths: $currentPath"
        }

        $parentPath = [System.IO.Path]::GetDirectoryName($currentPath)
        if ([string]::IsNullOrEmpty($parentPath) -or $parentPath -eq $currentPath) {
            break
        }
        $currentPath = $parentPath
    }
}

try {
    # Resolve configuration and output paths from the project root, not the caller's working directory.
    $projectRoot = [System.IO.Path]::GetFullPath((Split-Path -Parent $PSScriptRoot))
    Assert-NoReparsePoints -Path $projectRoot
    $configPath = Join-Path $projectRoot 'local\live_config.json'
    Assert-NoReparsePoints -Path $configPath

    if (-not (Test-Path -LiteralPath $configPath -PathType Leaf)) {
        throw 'The live configuration file was not found.'
    }

    try {
        $config = Get-Content -LiteralPath $configPath -Raw | ConvertFrom-Json -ErrorAction Stop
    }
    catch {
        throw 'The live configuration file is not valid JSON.'
    }

    $vmName = $config.windows.vm_name
    if (-not ($vmName -is [string]) -or [string]::IsNullOrWhiteSpace($vmName)) {
        throw 'The Windows VM name must be a non-empty string in local/live_config.json.'
    }
    $vmName = $vmName.Trim()

    $outputPath = $null
    if (-not [string]::IsNullOrWhiteSpace($OutputFile)) {
        if (($OutputFile -split '[\\/]') -contains '..') {
            throw 'Parent-directory components are not allowed in the output path.'
        }

        $localDirectory = [System.IO.Path]::GetFullPath((Join-Path $projectRoot 'local'))
        Assert-NoReparsePoints -Path $localDirectory
        if (-not (Test-Path -LiteralPath $localDirectory -PathType Container)) {
            throw 'The project local directory does not exist.'
        }

        if ([System.IO.Path]::IsPathRooted($OutputFile)) {
            $outputPath = [System.IO.Path]::GetFullPath($OutputFile)
        }
        else {
            $outputPath = [System.IO.Path]::GetFullPath((Join-Path $projectRoot $OutputFile))
        }

        $localPrefix = $localDirectory.TrimEnd(
            [System.IO.Path]::DirectorySeparatorChar,
            [System.IO.Path]::AltDirectorySeparatorChar
        ) + [System.IO.Path]::DirectorySeparatorChar
        if (-not $outputPath.StartsWith($localPrefix, [System.StringComparison]::OrdinalIgnoreCase)) {
            throw 'The output file must be inside the project local directory.'
        }
        Assert-NoReparsePoints -Path $outputPath

        $outputParent = [System.IO.Path]::GetDirectoryName($outputPath)
        if (-not (Test-Path -LiteralPath $outputParent -PathType Container)) {
            throw 'The output file parent directory does not exist.'
        }
        if (Test-Path -LiteralPath $outputPath -PathType Container) {
            throw 'The output path must name a file.'
        }
    }

    $credential = Get-Credential -Message 'Enter credentials for the configured Windows VM.'
    if ($null -eq $credential) {
        throw 'Credential entry was cancelled.'
    }

    # Use PowerShell Direct for read-only collection from the configured VM.
    try {
        $remoteResults = @(
            Invoke-Command -VMName $vmName -Credential $credential -ErrorAction Stop -ScriptBlock {
                $ErrorActionPreference = 'Stop'

                $hostname = $env:COMPUTERNAME
                if ([string]::IsNullOrWhiteSpace($hostname)) {
                    throw 'The remote computer name was unavailable.'
                }

                $profiles = @(Get-NetFirewallProfile -ErrorAction Stop)
                $expectedProfiles = @('Domain', 'Private', 'Public')
                $allProfilesEnabled = $true
                foreach ($profileName in $expectedProfiles) {
                    $matchingProfiles = @($profiles | Where-Object { $_.Name -eq $profileName })
                    if ($matchingProfiles.Count -ne 1) {
                        throw "The $profileName firewall profile could not be collected."
                    }

                    $enabledValue = [string]$matchingProfiles[0].Enabled
                    switch -CaseSensitive ($enabledValue) {
                        'True' { $profileEnabled = $true }
                        'False' { $profileEnabled = $false }
                        default { throw "The $profileName firewall profile has an unsupported Enabled value." }
                    }

                    if (-not $profileEnabled) {
                        $allProfilesEnabled = $false
                    }
                }

                $volumes = @(Get-Volume -DriveLetter 'C' -ErrorAction Stop)
                if ($volumes.Count -ne 1 -or $null -eq $volumes[0].Size -or
                    $null -eq $volumes[0].SizeRemaining) {
                    throw 'The C: volume capacity could not be collected.'
                }

                try {
                    $capacity = [decimal]$volumes[0].Size
                    $remaining = [decimal]$volumes[0].SizeRemaining
                }
                catch {
                    throw 'The C: volume capacity values were invalid.'
                }

                if ($capacity -le 0 -or $remaining -lt 0 -or $remaining -gt $capacity) {
                    throw 'The C: volume capacity values were outside the valid range.'
                }

                $freePercent = [Math]::Round([double](($remaining / $capacity) * 100), 2)

                [pscustomobject]@{
                    hostname         = [string]$hostname
                    firewall_enabled = [bool]$allProfilesEnabled
                    disk_free_percent = [double]$freePercent
                }
            }
        )
    }
    catch {
        throw 'Remote collection failed. Check the configured VM, credentials, and PowerShell Direct availability.'
    }

    if ($remoteResults.Count -ne 1) {
        throw 'The remote system did not return exactly one system result.'
    }

    $remoteResult = $remoteResults[0]
    if (-not ($remoteResult.hostname -is [string]) -or
        [string]::IsNullOrWhiteSpace($remoteResult.hostname) -or
        -not ($remoteResult.firewall_enabled -is [bool]) -or
        $null -eq $remoteResult.disk_free_percent) {
        throw 'The remote system result did not contain valid collection values.'
    }

    $diskFreePercent = [double]$remoteResult.disk_free_percent
    if ([double]::IsNaN($diskFreePercent) -or [double]::IsInfinity($diskFreePercent) -or
        $diskFreePercent -lt 0 -or $diskFreePercent -gt 100) {
        throw 'The collected disk free percentage was outside the valid range.'
    }

    # Rebuild the object explicitly so remoting metadata is never included in the JSON.
    $system = [pscustomobject]@{
        hostname         = $remoteResult.hostname
        os               = 'Windows'
        firewall_enabled = $remoteResult.firewall_enabled
        disk_free_percent = $diskFreePercent
    }
    $json = ConvertTo-Json -InputObject @($system) -Depth 3

    if ($null -ne $outputPath) {
        Set-Content -LiteralPath $outputPath -Value $json -Encoding UTF8 -ErrorAction Stop
    }
    else {
        Write-Output $json
    }

    exit 0
}
catch {
    [Console]::Error.WriteLine("Windows live collection failed: {0}", $_.Exception.Message)
    exit 1
}