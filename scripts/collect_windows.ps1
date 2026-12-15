# A hashtable stores name/value pairs, and [PSCustomObject] turns it into a structured PowerShell object.
$win01 = [PSCustomObject]@{
    hostname          = "WIN01"
    os                = "Windows"
    firewall_enabled  = $false
    disk_free_percent = [int]18
}

# The second PSCustomObject preserves the same property names with simulated WIN02 values.
$win02 = [PSCustomObject]@{
    hostname          = "WIN02"
    os                = "Windows"
    firewall_enabled  = $true
    disk_free_percent = [int]35
}

# A PowerShell array holds both objects; ConvertTo-Json serializes the entire array as one JSON document.
$windowsSystems = @($win01, $win02)
$windowsSystems | ConvertTo-Json