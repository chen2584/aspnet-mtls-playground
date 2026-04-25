# generate-certs.ps1
# Generates a self-signed root CA, server certificate, and client certificate for mTLS development.
# All certificates are exported as PFX files with password "devonly".
# Usage: pwsh ./generate-certs.ps1

$ErrorActionPreference = "Stop"

$pfxPassword = ConvertTo-SecureString -String "devonly" -Force -AsPlainText
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Definition

# --- Root CA ---
$caParams = @{
    Subject           = "CN=MyMtlsDevCA"
    KeyAlgorithm      = "RSA"
    KeyLength          = 2048
    CertStoreLocation = "Cert:\CurrentUser\My"
    NotAfter          = (Get-Date).AddYears(5)
    KeyUsage          = "CertSign", "CRLSign", "DigitalSignature"
    KeyExportPolicy   = "Exportable"
    TextExtension     = @("2.5.29.19={text}CA=true")
}
$caCert = New-SelfSignedCertificate @caParams
Write-Host "Created Root CA: $($caCert.Thumbprint)"

# --- Server Certificate (signed by CA) ---
$serverParams = @{
    Subject           = "CN=localhost"
    KeyAlgorithm      = "RSA"
    KeyLength          = 2048
    CertStoreLocation = "Cert:\CurrentUser\My"
    NotAfter          = (Get-Date).AddYears(1)
    Signer            = $caCert
    TextExtension     = @(
        "2.5.29.37={text}1.3.6.1.5.5.7.3.1"          # Server Authentication EKU
        "2.5.29.17={text}DNS=localhost"                 # SAN
    )
    KeyExportPolicy   = "Exportable"
}
$serverCert = New-SelfSignedCertificate @serverParams
Write-Host "Created Server Certificate: $($serverCert.Thumbprint)"

# --- Client Certificate (signed by CA) ---
$clientParams = @{
    Subject           = "CN=MyClient"
    KeyAlgorithm      = "RSA"
    KeyLength          = 2048
    CertStoreLocation = "Cert:\CurrentUser\My"
    NotAfter          = (Get-Date).AddYears(1)
    Signer            = $caCert
    TextExtension     = @(
        "2.5.29.37={text}1.3.6.1.5.5.7.3.2"          # Client Authentication EKU
    )
    KeyExportPolicy   = "Exportable"
}
$clientCert = New-SelfSignedCertificate @clientParams
Write-Host "Created Client Certificate: $($clientCert.Thumbprint)"

# --- Export PFX files ---
$caCert | Export-PfxCertificate -FilePath (Join-Path $scriptDir "ca.pfx") -Password $pfxPassword | Out-Null
Write-Host "Exported ca.pfx"

$serverCert | Export-PfxCertificate -FilePath (Join-Path $scriptDir "server.pfx") -Password $pfxPassword | Out-Null
Write-Host "Exported server.pfx"

$clientCert | Export-PfxCertificate -FilePath (Join-Path $scriptDir "client.pfx") -Password $pfxPassword | Out-Null
Write-Host "Exported client.pfx"

# --- Cleanup certificates from the store ---
Remove-Item "Cert:\CurrentUser\My\$($caCert.Thumbprint)" -ErrorAction SilentlyContinue
Remove-Item "Cert:\CurrentUser\My\$($serverCert.Thumbprint)" -ErrorAction SilentlyContinue
Remove-Item "Cert:\CurrentUser\My\$($clientCert.Thumbprint)" -ErrorAction SilentlyContinue

# --- Print client certificate thumbprint for configuration ---
Write-Host ""
Write-Host "Client Certificate Thumbprint (use in appsettings.json):"
Write-Host $clientCert.Thumbprint
