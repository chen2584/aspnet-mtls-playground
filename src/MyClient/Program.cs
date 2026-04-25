using System.Net.Security;
using System.Security.Cryptography.X509Certificates;

// Load client certificate
var clientCert = X509CertificateLoader.LoadPkcs12FromFile("../certs/client.pfx", "devonly");

// Load CA certificate for server certificate validation
var caCert = X509CertificateLoader.LoadPkcs12FromFile("../certs/ca.pfx", "devonly");

// Why SocketsHttpHandler with SslClientAuthenticationOptions instead of HttpClientHandler?
// On Windows, HttpClientHandler uses SChannel which silently drops client certificates during
// the TLS handshake if it can't build a trusted chain (our CA isn't in the OS trust store).
// SocketsHttpHandler with LocalCertificateSelectionCallback bypasses this — it directly provides
// the client cert to the TLS layer without SChannel's chain-building requirement.
// To remove this workaround: install the CA into the Windows trust store (certutil -addstore Root ca.pfx).
var handler = new SocketsHttpHandler
{
    SslOptions = new SslClientAuthenticationOptions
    {
        // Directly return the client cert — bypasses SChannel's chain lookup
        LocalCertificateSelectionCallback = (sender, targetHost, localCerts, remoteCert, acceptableIssuers) => clientCert,

        // Validate the server cert against our custom CA (not the OS trust store)
        RemoteCertificateValidationCallback = (sender, cert, chain, errors) =>
        {
            using var customChain = new X509Chain();
            customChain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
            customChain.ChainPolicy.CustomTrustStore.Add(caCert);
            customChain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
            return customChain.Build((X509Certificate2)cert!);
        },

        ClientCertificates = new X509CertificateCollection { clientCert }
    }
};

var client = new HttpClient(handler);
var response = await client.GetStringAsync("https://localhost:7277/weatherforecast");
Console.WriteLine(response);
