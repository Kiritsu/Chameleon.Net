using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using Chameleon.Net.Tests.Support;
using Chameleon.Net.Tls;

namespace Chameleon.Net.Tests.Tls;

/// <summary>Against a private CA the validator trusts, so that only the check under test can fail.</summary>
public sealed class SystemCertificateValidatorTests
{
    /// <summary>Whoever holds, say, a client certificate from a trusted CA must not be able to pose as a server with it.</summary>
    [Theory]
    [InlineData(TestAuthority.ClientAuthentication)]
    [InlineData("1.3.6.1.5.5.7.3.3")] // Code signing.
    [InlineData("1.3.6.1.5.5.7.3.4")] // E-mail protection.
    public void ATrustedCertificateForAnotherPurposeIsRejected(string usage)
    {
        var exception = Assert.Throws<AuthenticationException>(() => Validate(usage, "server.example", "server.example"));

        Assert.StartsWith("Certificate chain validation failed for 'server.example'", exception.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(TestAuthority.ServerAuthentication)]
    [InlineData(null)]
    public void AServerCertificateOrOneWithoutExtendedKeyUsageIsAccepted(string? usage) => Validate(usage, "server.example", "server.example");

    [Theory]
    [InlineData("*.server.example", "www.server.example", true)]
    [InlineData("*.server.example", "WWW.server.example.", true)]
    [InlineData("*.server.example", "a.www.server.example", false)]
    [InlineData("*.server.example", "server.example", false)]
    [InlineData("*.example", "server.example", false)] // A whole top-level domain: SChannel and OpenSSL refuse it too.
    [InlineData("server.example", "other.example", false)]
    public void HostNamesMatchAsInSslStream(string dnsName, string host, bool accepted)
    {
        if (accepted)
        {
            Validate(TestAuthority.ServerAuthentication, dnsName, host);
        }
        else
        {
            Assert.Equal($"Certificate does not match host '{host}'.",
                Assert.Throws<AuthenticationException>(() => Validate(TestAuthority.ServerAuthentication, dnsName, host)).Message);
        }
    }

    private static void Validate(string? usage, string dnsName, string host)
    {
        using var authority = new TestAuthority();
        using var leaf = authority.Issue("CN=leaf", usage, dnsName: dnsName);
        new SystemCertificateValidator { TrustedRoots = [authority.Certificate] }.Validate([leaf], host);
    }
}
