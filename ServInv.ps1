
# CVE-2026-105519 Enterprise Exposure Inventory
# Read-only discovery across all AD forest domains

param(
    [string]$OutputPath = "C:\Temp\CVE-2026-105519",
    [int]$ThrottleLimit = 32,
    [string]$ServerList
)

Import-Module ActiveDirectory -ErrorAction Stop

New-Item -Path $OutputPath `
    -ItemType Directory -Force | Out-Null

$DiscoveryErrors = @()

# Discover servers across all forest domains
# Alternatively, supply a text file of server FQDNs

if ($ServerList) {
    $Servers = Get-Content $ServerList |
        ForEach-Object { $_.Trim() } |
        Where-Object { $_ } |
        Sort-Object -Unique
}
else {
    $Servers = foreach ($Domain in (Get-ADForest).Domains) {

        Write-Host "Discovering servers in $Domain" `
            -ForegroundColor Cyan

        try {
            Get-ADComputer -Server $Domain `
                -Filter {
                    Enabled -eq $true -and
                    OperatingSystem -like "*Windows Server*"
                } `
                -Properties DNSHostName `
                -ErrorAction Stop |
                Where-Object DNSHostName |
                Select-Object -ExpandProperty DNSHostName
        }
        catch {
            $DiscoveryErrors += "$Domain : $_"
        }
    }

    $Servers = $Servers | Sort-Object -Unique
}

$Servers = @($Servers)

$Servers | Out-File "$OutputPath\ServerInventory.txt"

$DiscoveryErrors |
    Out-File "$OutputPath\DomainDiscoveryErrors.txt"

Write-Host "Total servers discovered: $($Servers.Count)" `
    -ForegroundColor Green

if ($Servers.Count -eq 0) {
    throw "No servers discovered."
}

# Remote read-only assessment

$Scan = {

    $ErrorActionPreference = "Stop"

    $Errors = @()
    $FormsApps = @()
    $RestrictedApps = @()
    $MatchedApps = @()
    $AppDetails = @()
    $Bindings = @()

    $OS = Get-CimInstance Win32_OperatingSystem

    $Build = Get-ItemProperty `
        "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion"

    $IIS = Get-Service W3SVC `
        -ErrorAction SilentlyContinue

    $Exchange = Test-Path `
        "HKLM:\SOFTWARE\Microsoft\ExchangeServer\v15\Setup"

    $ExchangeLegacy = Test-Path `
        "HKLM:\SOFTWARE\Microsoft\ExchangeServer\v14\Setup"

    $Exchange = $Exchange -or $ExchangeLegacy

    $IISInstalled = [bool]$IIS

    $IISServiceStatus = if ($IIS) {
        [string]$IIS.Status
    }
    else {
        "Not Installed"
    }

    $SiteCount = 0
    $AppCount = 0

    if ($IISInstalled) {

        try {
            Add-Type -Path (
                "$env:windir\System32\inetsrv\" +
                "Microsoft.Web.Administration.dll"
            )

            $Manager = New-Object `
                Microsoft.Web.Administration.ServerManager

            try {

                foreach ($Site in $Manager.Sites) {

                    $SiteCount++

                    foreach ($Binding in $Site.Bindings) {
                        $Bindings += (
                            "$($Site.Name):" +
                            "$($Binding.Protocol):" +
                            "$($Binding.BindingInformation)"
                        )
                    }

                    foreach ($App in $Site.Applications) {

                        $AppCount++

                        $AppName = "$($Site.Name)$($App.Path)"

                        try {

                            # Effective application configuration
                            $Config = $Manager.GetWebConfiguration(
                                $Site.Name,
                                $App.Path
                            )

                            # ASP.NET authentication
                            $Auth = $Config.GetSection(
                                "system.web/authentication"
                            )

                            $AuthMode = [string](
                                $Auth.GetAttributeValue("mode")
                            )

                            $FormsEnabled = $AuthMode -eq "Forms"

                            # ASP.NET authorization
                            $Restricted = $false

                            $Authorization = $Config.GetSection(
                                "system.web/authorization"
                            )

                            foreach ($Rule in $Authorization.GetCollection()) {

                                $Action = [string]$Rule.ElementTagName

                                if ($Action -eq "deny") {
                                    $Restricted = $true
                                }

                                if ($Action -eq "allow") {

                                    $Users = [string](
                                        $Rule.GetAttributeValue("users")
                                    )

                                    $Roles = [string](
                                        $Rule.GetAttributeValue("roles")
                                    )

                                    if (
                                        ($Users -and $Users -ne "*") -or
                                        $Roles
                                    ) {
                                        $Restricted = $true
                                    }
                                }
                            }

                            # Native IIS URL authorization
                            try {

                                $IISAuth = $Config.GetSection(
                                    "system.webServer/security/authorization"
                                )

                                foreach ($Rule in $IISAuth.GetCollection()) {

                                    $AccessType = [string](
                                        $Rule.GetAttributeValue("accessType")
                                    )

                                    $Users = [string](
                                        $Rule.GetAttributeValue("users")
                                    )

                                    $Roles = [string](
                                        $Rule.GetAttributeValue("roles")
                                    )

                                    if (
                                        $AccessType -eq "Deny" -or
                                        ($Users -and $Users -ne "*") -or
                                        $Roles
                                    ) {
                                        $Restricted = $true
                                    }
                                }
                            }
                            catch {
                                $Errors += "$AppName IIS authorization: $_"
                            }

                            if ($FormsEnabled) {
                                $FormsApps += $AppName
                            }

                            if ($Restricted) {
                                $RestrictedApps += $AppName
                            }

                            if ($FormsEnabled -and $Restricted) {
                                $MatchedApps += $AppName
                            }

                            $AppDetails += (
                                "$AppName | " +
                                "Auth=$AuthMode | " +
                                "Restricted=$Restricted | " +
                                "SiteState=$($Site.State)"
                            )
                        }
                        catch {
                            $Errors += "$AppName : $_"
                        }
                    }
                }
            }
            finally {
                $Manager.Dispose()
            }
        }
        catch {
            $Errors += "IIS configuration: $_"
        }
    }

    # Conservative exposure classification
    # No server with incomplete checks is cleared

    $Status = if ($MatchedApps.Count -gt 0) {
        "Potentially Impacted"
    }
    elseif ($Exchange) {
        "Exchange - Review Required"
    }
    elseif ($FormsApps.Count -gt 0) {
        "Forms Auth - Review Required"
    }
    elseif ($Errors.Count -gt 0) {
        "Unknown - Configuration Error"
    }
    elseif ($IISInstalled) {
        "IIS - Review Required"
    }
    else {
        "Not Applicable - IIS Not Detected"
    }

    [PSCustomObject]@{
        ComputerName          = $env:COMPUTERNAME
        Domain                = $env:USERDNSDOMAIN
        OperatingSystem       = $OS.Caption
        OSBuild               = "$($Build.CurrentBuild).$($Build.UBR)"
        IISInstalled          = $IISInstalled
        IISServiceStatus      = $IISServiceStatus
        ExchangeInstalled     = $Exchange
        SiteCount             = $SiteCount
        ApplicationCount      = $AppCount
        FormsAuthDetected     = ($FormsApps.Count -gt 0)
        AuthorizationDetected = ($RestrictedApps.Count -gt 0)
        MatchingApplications  = ($MatchedApps -join "; ")
        FormsApplications     = ($FormsApps -join "; ")
        RestrictedApplications = ($RestrictedApps -join "; ")
        ApplicationDetails    = ($AppDetails -join "; ")
        IISBindings           = ($Bindings -join "; ")
        Assessment            = $Status
        ConfigurationErrors   = ($Errors -join "; ")
        LastBoot              = $OS.LastBootUpTime
        ScanTimeUTC           = (Get-Date).ToUniversalTime()
    }
}

# Execute in parallel

$RemoteErrors = @()

$SessionOptions = New-PSSessionOption `
    -OpenTimeout 15000 `
    -OperationTimeout 120000

Write-Host "Starting remote assessment..." `
    -ForegroundColor Cyan

$Results = @(Invoke-Command `
    -ComputerName $Servers `
    -ScriptBlock $Scan `
    -ThrottleLimit $ThrottleLimit `
    -SessionOption $SessionOptions `
    -ErrorAction SilentlyContinue `
    -ErrorVariable +RemoteErrors)

# Export complete inventory

$Results |
    Select-Object PSComputerName, * `
        -ExcludeProperty RunspaceId, PSShowComputerName |
    Export-Csv "$OutputPath\FullInventory.csv" `
        -NoTypeInformation

# Highest-confidence exposure candidates

$Impacted = @($Results | Where-Object {
    $_.Assessment -eq "Potentially Impacted"
})

$Impacted |
    Export-Csv "$OutputPath\PotentiallyImpacted.csv" `
        -NoTypeInformation

# All servers requiring review

$Review = @($Results | Where-Object {
    $_.Assessment -ne "Not Applicable - IIS Not Detected"
})

$Review |
    Export-Csv "$OutputPath\RequiresReview.csv" `
        -NoTypeInformation

# All IIS servers

$Results |
    Where-Object IISInstalled -eq $true |
    Export-Csv "$OutputPath\IISServers.csv" `
        -NoTypeInformation

# All Exchange servers

$Results |
    Where-Object ExchangeInstalled -eq $true |
    Export-Csv "$OutputPath\ExchangeServers.csv" `
        -NoTypeInformation

# Configuration errors

$Results |
    Where-Object ConfigurationErrors |
    Export-Csv "$OutputPath\ConfigurationErrors.csv" `
        -NoTypeInformation

# Unscanned servers

$Completed = @($Results.PSComputerName)

$Unscanned = @($Servers | Where-Object {
    $_ -notin $Completed
})

$Unscanned | ForEach-Object {
    [PSCustomObject]@{
        Server     = $_
        Assessment = "Unknown - Remote Scan Failed"
    }
} | Export-Csv "$OutputPath\UnscannedServers.csv" `
    -NoTypeInformation

$RemoteErrors |
    Out-File "$OutputPath\RemoteErrors.txt"

# Final summary

$Summary = [PSCustomObject]@{
    TotalDiscovered      = $Servers.Count
    TotalScanned         = $Results.Count
    Unscanned            = $Unscanned.Count
    IISServers           = @($Results | Where-Object IISInstalled).Count
    ExchangeServers      = @($Results | Where-Object ExchangeInstalled).Count
    FormsAuthServers     = @($Results | Where-Object FormsAuthDetected).Count
    PotentiallyImpacted  = $Impacted.Count
    RequiresReview       = $Review.Count
    ConfigurationErrors  = @($Results | Where-Object ConfigurationErrors).Count
    DomainDiscoveryErrors = $DiscoveryErrors.Count
}

$Summary | Format-List

$Summary |
    Export-Csv "$OutputPath\Summary.csv" `
        -NoTypeInformation

Write-Host "Assessment complete: $OutputPath" `
    -ForegroundColor Green
