using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Authentication.Certificate;
using Microsoft.AspNetCore.Server.Kestrel.Https;

var builder = WebApplication.CreateBuilder(args);

var certOptions = builder.Configuration.GetSection("CertificateAuth").Get<CertificateAuthOptions>()
    ?? throw new InvalidOperationException("CertificateAuth configuration section is missing.");

var serverCert = X509CertificateLoader.LoadPkcs12FromFile(certOptions.ServerCertPath, certOptions.CertPassword);
var caCert = X509CertificateLoader.LoadPkcs12FromFile(certOptions.CaCertPath, certOptions.CertPassword);

// Why TlsHandshakeCallbackOptions instead of ConfigureHttpsDefaults?
// On Windows, Kestrel uses SChannel for TLS. With self-signed CAs (not in the OS trust store),
// SChannel rejects client certificates during the TLS handshake — before application code runs.
// TlsHandshakeCallbackOptions lets us provide SslServerAuthenticationOptions directly, bypassing
// SChannel's default chain validation. This requires an explicit endpoint (ListenLocalhost)
// because ConfigureHttpsDefaults doesn't support TlsHandshakeCallbackOptions.
// To remove this workaround: install the CA into the Windows trust store (certutil -addstore Root ca.pfx).
builder.WebHost.ConfigureKestrel(serverOptions =>
{
    serverOptions.ListenLocalhost(7277, listenOptions =>
    {
        listenOptions.UseHttps(new TlsHandshakeCallbackOptions
        {
            OnConnection = context => ValueTask.FromResult(new SslServerAuthenticationOptions
            {
                ServerCertificate = serverCert,
                ClientCertificateRequired = true,
                // Accept any client cert at TLS level — real validation (chain + thumbprint)
                // happens in the certificate authentication middleware below.
                RemoteCertificateValidationCallback = (_, _, _, _) => true,
            })
        });
    });
});

// Application-level certificate validation — this is where the real security checks happen.
// The TLS layer above accepts any cert; this middleware validates chain trust and thumbprint.
builder.Services.AddAuthentication(CertificateAuthenticationDefaults.AuthenticationScheme)
    .AddCertificate(options =>
    {
        options.AllowedCertificateTypes = CertificateTypes.All;
        options.ChainTrustValidationMode = X509ChainTrustMode.CustomRootTrust;
        options.CustomTrustStore.Add(caCert);
        options.RevocationMode = X509RevocationMode.NoCheck;
        options.Events = new CertificateAuthenticationEvents
        {
            OnCertificateValidated = context =>
            {
                var thumbprint = context.ClientCertificate.Thumbprint;
                // Validate the client certificate's thumbprint against the allowed thumbprint from configuration.
                if (string.Equals(thumbprint, certOptions.AllowedThumbprint, StringComparison.OrdinalIgnoreCase))
                    context.Success();
                else
                    context.Fail("Thumbprint mismatch");
                return Task.CompletedTask;
            }
        };
    });

builder.Services.AddAuthorization();
builder.Services.AddOpenApi();

var app = builder.Build();

if (app.Environment.IsDevelopment())
    app.MapOpenApi();

app.UseAuthentication();
app.UseAuthorization();

var summaries = new[]
{
    "Freezing", "Bracing", "Chilly", "Cool", "Mild", "Warm", "Balmy", "Hot", "Sweltering", "Scorching"
};

app.MapGet("/weatherforecast", () =>
{
    var forecast = Enumerable.Range(1, 5).Select(index =>
        new WeatherForecast(
            DateOnly.FromDateTime(DateTime.Now.AddDays(index)),
            Random.Shared.Next(-20, 55),
            summaries[Random.Shared.Next(summaries.Length)]
        )).ToArray();
    return forecast;
})
.WithName("GetWeatherForecast")
.RequireAuthorization();

app.Run();

record WeatherForecast(DateOnly Date, int TemperatureC, string? Summary)
{
    public int TemperatureF => 32 + (int)(TemperatureC / 0.5556);
}
