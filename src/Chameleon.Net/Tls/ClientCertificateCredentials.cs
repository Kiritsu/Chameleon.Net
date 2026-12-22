using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Org.BouncyCastle.Tls;
using Org.BouncyCastle.Tls.Crypto;
using CertificateRequest = Org.BouncyCastle.Tls.CertificateRequest;

namespace Chameleon.Net.Tls;

/// <summary>Signs the CertificateVerify message with the certificate's own .NET key object, so the key needn't be exportable.</summary>
internal sealed class ClientCertificateCredentials(X509Certificate2 certificate, ClientSignatureScheme scheme, Certificate message) : TlsCredentialedSigner
{
    public Certificate Certificate => message;

    public SignatureAndHashAlgorithm SignatureAndHashAlgorithm => new((short)(scheme.Code >> 8), (short)(scheme.Code & 0xFF));

    /// <summary>Null: BouncyCastle then hashes the message itself and asks for a signature of the hash.</summary>
    public TlsStreamSigner? GetStreamSigner() => null;

    public byte[] GenerateRawSignature(byte[] hash)
    {
        try
        {
            if (scheme.RsaPadding is { } padding)
            {
                using var rsa = certificate.GetRSAPrivateKey() ?? throw new CryptographicException("The certificate has no usable RSA private key.");
                return rsa.SignHash(hash, scheme.Hash, padding);
            }

            using var ecdsa = certificate.GetECDsaPrivateKey() ?? throw new CryptographicException("The certificate has no usable ECDSA private key.");
            return ecdsa.SignHash(hash, DSASignatureFormat.Rfc3279DerSequence);
        }
        catch (Exception exception) when (exception is not IOException)
        {
            throw new TlsFatalAlert(AlertDescription.internal_error, $"Signing with the client certificate '{certificate.Subject}' failed: {exception.Message}", exception);
        }
    }
}

/// <param name="Code">The TLS SignatureScheme.</param>
/// <param name="RsaPadding">Null for ECDSA.</param>
/// <param name="CurveOid">The curve TLS 1.3 ties an ECDSA scheme to; TLS 1.2 takes any.</param>
internal sealed record ClientSignatureScheme(ushort Code, HashAlgorithmName Hash, int HashLength, RSASignaturePadding? RsaPadding, string? CurveOid)
{
    private const string RsaOid = "1.2.840.113549.1.1.1";
    private const string EcOid = "1.2.840.10045.2.1";

    /// <summary>In BoringSSL's order of preference, without SHA-1.</summary>
    private static readonly ClientSignatureScheme[] Preferred =
    [
        new(0x0403, HashAlgorithmName.SHA256, 32, null, "1.2.840.10045.3.1.7"),
        new(0x0804, HashAlgorithmName.SHA256, 32, RSASignaturePadding.Pss, null),
        new(0x0401, HashAlgorithmName.SHA256, 32, RSASignaturePadding.Pkcs1, null),
        new(0x0503, HashAlgorithmName.SHA384, 48, null, "1.3.132.0.34"),
        new(0x0805, HashAlgorithmName.SHA384, 48, RSASignaturePadding.Pss, null),
        new(0x0501, HashAlgorithmName.SHA384, 48, RSASignaturePadding.Pkcs1, null),
        new(0x0603, HashAlgorithmName.SHA512, 64, null, "1.3.132.0.35"),
        new(0x0806, HashAlgorithmName.SHA512, 64, RSASignaturePadding.Pss, null),
        new(0x0601, HashAlgorithmName.SHA512, 64, RSASignaturePadding.Pkcs1, null),
    ];

    /// <summary>The scheme to sign with, among those the server asked for; null when the certificate's key fits none.</summary>
    public static ClientSignatureScheme? Choose(X509Certificate2 certificate, CertificateRequest request)
    {
        if (request.SupportedSignatureAlgorithms is not { } offered)
        {
            return null;
        }

        var isRsa = certificate.GetKeyAlgorithm() == RsaOid;
        if (!isRsa && certificate.GetKeyAlgorithm() != EcOid)
        {
            return null;
        }

        var isTls13 = request.CertificateTypes is null;
        if (!isTls13 && !request.CertificateTypes!.Contains(isRsa ? ClientCertificateType.rsa_sign : ClientCertificateType.ecdsa_sign))
        {
            return null;
        }

        var curve = isRsa ? null : CurveOf(certificate);
        using var rsa = isRsa ? certificate.GetRSAPublicKey() : null;
        return Preferred.FirstOrDefault(scheme =>
            offered.Any(algorithm => algorithm.Hash == scheme.Code >> 8 && algorithm.Signature == (scheme.Code & 0xFF))
            && scheme.RsaPadding is not null == isRsa
            && (isRsa ? scheme.FitsRsa(rsa!.KeySize, isTls13) : !isTls13 || scheme.CurveOid == curve));
    }

    // TLS 1.3 dropped PKCS #1 v1.5. PSS needs room for the hash, a salt as long, and two bytes.
    private bool FitsRsa(int keySize, bool isTls13) =>
        RsaPadding == RSASignaturePadding.Pss ? (keySize + 6) / 8 >= (2 * HashLength) + 2 : !isTls13;

    private static string? CurveOf(X509Certificate2 certificate)
    {
        try
        {
            return AsnDecoder.ReadObjectIdentifier(certificate.GetKeyAlgorithmParameters(), AsnEncodingRules.DER, out _);
        }
        catch (AsnContentException)
        {
            // Explicit curve parameters.
            return null;
        }
    }
}
