using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Chameleon.Net.Tests.Support;

/// <summary>A throwaway CA. The certificates it issues have a private key that can sign but not be exported, like one from an OS store.</summary>
internal sealed class TestAuthority : IDisposable
{
    public const string ServerAuthentication = "1.3.6.1.5.5.7.3.1";
    public const string ClientAuthentication = "1.3.6.1.5.5.7.3.2";

    private readonly ECDsa _key = ECDsa.Create(ECCurve.NamedCurves.nistP256);

    public TestAuthority(string name = "CN=Test CA")
    {
        Certificate = AuthorityRequest(name).CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-2), DateTimeOffset.UtcNow.AddDays(2));
    }

    private TestAuthority(TestAuthority issuer, string name)
    {
        using var certificate = AuthorityRequest(name).Create(issuer.Certificate, DateTimeOffset.UtcNow.AddDays(-2), DateTimeOffset.UtcNow.AddDays(2), Serial());
        Certificate = certificate.CopyWithPrivateKey(_key);
    }

    public X509Certificate2 Certificate { get; }

    public TestAuthority Intermediate(string name) => new(this, name);

    /// <param name="usage">The one extended key usage; null leaves the extension out.</param>
    /// <param name="key">An RSA or ECDSA key; P-256 when null.</param>
    /// <param name="dnsName">A subjectAltName.</param>
    public X509Certificate2 Issue(string name, string? usage, AsymmetricAlgorithm? key = null, string? dnsName = null, X509KeyUsageFlags keyUsage = X509KeyUsageFlags.DigitalSignature)
    {
        using var fallback = key is null ? ECDsa.Create(ECCurve.NamedCurves.nistP256) : null;
        key ??= fallback!;
        var request = key is RSA rsa
            ? new CertificateRequest(name, rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
            : new CertificateRequest(name, (ECDsa)key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509KeyUsageExtension(keyUsage, critical: true));
        if (usage is not null)
        {
            request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid(usage)], critical: false));
        }

        if (dnsName is not null)
        {
            var names = new SubjectAlternativeNameBuilder();
            names.AddDnsName(dnsName);
            request.CertificateExtensions.Add(names.Build());
        }

        using var certificate = request.Create(Certificate.SubjectName, X509SignatureGenerator.CreateForECDsa(_key),
            DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1), Serial());
        using var ephemeral = key is RSA rsaKey ? certificate.CopyWithPrivateKey(rsaKey) : certificate.CopyWithPrivateKey((ECDsa)key);
        return X509CertificateLoader.LoadPkcs12(ephemeral.Export(X509ContentType.Pfx), null);
    }

    public void Dispose()
    {
        Certificate.Dispose();
        _key.Dispose();
    }

    private CertificateRequest AuthorityRequest(string name)
    {
        var request = new CertificateRequest(name, _key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(certificateAuthority: true, hasPathLengthConstraint: false, 0, critical: true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, critical: true));
        return request;
    }

    private static byte[] Serial()
    {
        var serial = RandomNumberGenerator.GetBytes(12);
        serial[0] = 1;
        return serial;
    }
}
