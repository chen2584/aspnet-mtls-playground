public class CertificateAuthOptions
{
    public string AllowedThumbprint { get; set; } = string.Empty;
    public string CaCertPath { get; set; } = string.Empty;
    public string ServerCertPath { get; set; } = string.Empty;
    public string CertPassword { get; set; } = string.Empty;
}
