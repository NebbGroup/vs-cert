# Import IIS Express localhost cert(s) into Local Computer Trusted Root
$ErrorActionPreference = 'Stop'

# Require elevation for LocalMachine store writes
$isAdmin = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
	Write-Error 'Administrator privileges are required to write to LocalMachine\\Root. Re-run this script in an elevated PowerShell.'
	exit 1
}

# Find IIS Express localhost certificate(s) in CurrentUser Personal store
$certs = Get-ChildItem Cert:\CurrentUser\My |
	Where-Object { $_.FriendlyName -eq 'IIS Express Development Certificate' -and $_.Subject -match 'CN=localhost' }

if (-not $certs) { exit 0 }

$store = New-Object System.Security.Cryptography.X509Certificates.X509Store('Root','LocalMachine')
try {
	$store.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite)
	foreach ($c in $certs) {
		$exists = $store.Certificates.Find(
			[System.Security.Cryptography.X509Certificates.X509FindType]::FindByThumbprint,
			$c.Thumbprint,
			$false
		).Count -gt 0
		if (-not $exists) { $store.Add($c) }
	}
	exit 0
}
catch {
	# Likely needs elevation to write to LocalMachine store
	Write-Error ($_.Exception.Message)
	exit 1
}
finally {
	$store.Close()
}
