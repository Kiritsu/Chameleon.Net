using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Org.BouncyCastle.Tls;
using Org.BouncyCastle.Tls.Crypto;
using CertificateRequest = Org.BouncyCastle.Tls.CertificateRequest;

namespace Chameleon.Net.Tls;

/// <summary>The client certificates of one handler or connector, as configured when it was made.</summary>
internal sealed class ClientCertificateSource
{
    private const string ClientAuthenticationOid = "1.3.6.1.5.5.7.3.2";
    private const string AnyUsageOid = "2.5.29.37.0";

    private readonly X509Certificate2[] _candidates;
    private readonly X509Certificate2[] _intermediates;
    private readonly ClientCertificateSelector? _selector;

    private ClientCertificateSource(X509Certificate2[] candidates, X509Certificate2[] intermediates, ClientCertificateSelector? selector)
    {
        _candidates = candidates;
        _intermediates = intermediates;
        _selector = selector;
        SessionScope = selector is null
            ? string.Join(',', candidates.Select(static certificate => certificate.GetCertHashString(HashAlgorithmName.SHA256)))
            : selector;
    }

    /// <summary>Compared by value to keep TLS sessions apart: the selector, or else the certificates to choose from.</summary>
    public object SessionScope { get; }

    /// <returns>Null when the options have neither certificates nor a selector.</returns>
    public static ClientCertificateSource? From(ChameleonOptions options)
    {
        var certificates = options.ClientCertificates?.ToArray() ?? [];
        var candidates = certificates.Where(static certificate => certificate.HasPrivateKey).ToArray();
        if (options.ClientCertificateSelector is null)
        {
            if (certificates.Length == 0)
            {
                return null;
            }

            if (candidates.Length == 0)
            {
                throw new ArgumentException($"None of the {nameof(ChameleonOptions.ClientCertificates)} has a private key.", nameof(options));
            }
        }

        return new ClientCertificateSource(candidates, certificates, options.ClientCertificateSelector);
    }

    public ClientCertificateAnswer ForConnection(string host, int port) => new(this, host, port);

    /// <summary>The credentials to answer with, or null for none.</summary>
    /// <param name="request">Offers signature schemes only from TLS 1.2 on; older versions get no certificate.</param>
    public TlsCredentials? Select(CertificateRequest request, string host, int port, TlsCrypto crypto)
    {
        X500DistinguishedName[] issuers = [.. (request.CertificateAuthorities ?? []).Select(static name => new X500DistinguishedName(name.GetEncoded()))];
        if (_selector is null)
        {
            return _candidates.Where(IsForClientAuthentication).Select(certificate => Credentials(certificate, issuers)).FirstOrDefault(static found => found is not null);
        }

        if (_selector(new ClientCertificateRequest(host, port, issuers)) is not { } selected)
        {
            return null;
        }

        if (!selected.HasPrivateKey)
        {
            throw new InvalidOperationException($"The client certificate '{selected.Subject}' selected for {host} has no private key.");
        }

        return Credentials(selected, acceptableIssuers: []) ?? throw new InvalidOperationException(
            $"The client certificate '{selected.Subject}' selected for {host} can't sign with any algorithm the server accepts.");

        TlsCredentials? Credentials(X509Certificate2 certificate, X500DistinguishedName[] acceptableIssuers)
        {
            if (ClientSignatureScheme.Choose(certificate, request) is not { } scheme)
            {
                return null;
            }

            var chain = Chain(certificate, acceptableIssuers);
            return chain is null ? null : new ClientCertificateCredentials(certificate, scheme, Message(chain, request, crypto));
        }
    }

    /// <summary>The certificate and its intermediates, without the root, which the server has. Null when the server named the issuers it
    /// accepts and none of them is in the chain.</summary>
    private List<byte[]>? Chain(X509Certificate2 certificate, X500DistinguishedName[] acceptableIssuers)
    {
        using var builder = new X509Chain();
        builder.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        // Only looking for the issuers: trust is the server's business, and downloading them would be traffic the profile's client doesn't make.
        builder.ChainPolicy.VerificationFlags = X509VerificationFlags.AllFlags;
        builder.ChainPolicy.DisableCertificateDownloads = true;
        builder.ChainPolicy.ExtraStore.AddRange(_intermediates);
        builder.Build(certificate);

        var chain = new List<byte[]> { certificate.RawData };
        var accepted = acceptableIssuers.Length == 0 || IsAccepted(certificate);
        foreach (var element in builder.ChainElements)
        {
            using var link = element.Certificate;
            accepted = accepted || IsAccepted(link);
            var isRoot = link.SubjectName.RawData.AsSpan().SequenceEqual(link.IssuerName.RawData);
            if (!isRoot && !link.RawDataMemory.Span.SequenceEqual(certificate.RawDataMemory.Span))
            {
                chain.Add(link.RawData);
            }
        }

        return accepted ? chain : null;

        bool IsAccepted(X509Certificate2 link) => acceptableIssuers.Any(issuer => string.Equals(issuer.Name, link.Issuer, StringComparison.Ordinal));
    }

    private static Certificate Message(List<byte[]> chain, CertificateRequest request, TlsCrypto crypto)
    {
        var certificates = chain.Select(crypto.CreateCertificate);
        // TLS 1.3 echoes the request's context, and has no certificate types.
        return request.CertificateTypes is null
            ? new Certificate(request.GetCertificateRequestContext(), [.. certificates.Select(static certificate => new CertificateEntry(certificate, null))])
            : new Certificate([.. certificates]);
    }

    /// <summary>The same conditions as HttpClientHandler: extensions that are absent don't restrict anything.</summary>
    private static bool IsForClientAuthentication(X509Certificate2 certificate) => certificate.Extensions.All(static extension => extension switch
    {
        X509KeyUsageExtension usage => usage.KeyUsages.HasFlag(X509KeyUsageFlags.DigitalSignature),
        X509EnhancedKeyUsageExtension usages => usages.EnhancedKeyUsages.Cast<Oid>().Any(static usage => usage.Value is ClientAuthenticationOid or AnyUsageOid),
        _ => true,
    });
}

/// <summary>Answers the certificate request of one connection's handshake.</summary>
internal sealed class ClientCertificateAnswer(ClientCertificateSource source, string host, int port)
{
    /// <summary>Whether a later connection may resume this one's session. A resumed session skips the certificate request, so not when a
    /// selector was asked (it may answer differently next time), nor when the request went unanswered.</summary>
    public bool SessionIsReusable { get; private set; } = true;

    public TlsCredentials? Answer(CertificateRequest request, TlsCrypto crypto)
    {
        SessionIsReusable = false;
        try
        {
            var credentials = source.Select(request, host, port, crypto);
            SessionIsReusable = credentials is not null && source.SessionScope is not ClientCertificateSelector;
            return credentials;
        }
        catch (Exception exception) when (exception is not TlsFatalAlert)
        {
            throw new TlsFatalAlert(AlertDescription.internal_error, $"No client certificate for {host}: {exception.Message}", exception);
        }
    }
}
