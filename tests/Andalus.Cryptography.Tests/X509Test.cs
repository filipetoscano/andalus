using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Pkcs;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.X509;
using Org.BouncyCastle.X509.Extension;
using System.Security.Cryptography;

namespace Andalus.Cryptography.Tests;

/// <summary />
public class X509Test
{
    /// <summary />
    [Theory]
    [InlineData( KeyType.EcdsaP256 )]
    [InlineData( KeyType.Rsa2048 )]
    public async Task SelfSignCreatesCa( KeyType keyType )
    {
        var ct = TestContext.Current.CancellationToken;
        var (p, key, csr) = await CreateCsrAsync( keyType, "Root CA", ct: ct );

        var cert = await X509.SelfSignAsync( p, key, csr, 30, cancellationToken: ct );

        Assert.Equal( cert.SubjectDN.ToString(), cert.IssuerDN.ToString() );
        Assert.Contains( "CN=Root CA", cert.SubjectDN.ToString() );
        Assert.NotEqual( -1, cert.GetBasicConstraints() );
        Assert.NotNull( SubjectKeyId( cert ) );
        AssertValidity( cert, 30 );
        cert.Verify( cert.GetPublicKey() );
    }


    /// <summary />
    [Theory]
    [InlineData( KeyType.Rsa2048, KeyType.EcdsaP256 )]
    [InlineData( KeyType.EcdsaP384, KeyType.Rsa2048 )]
    [InlineData( KeyType.EcdsaP256, KeyType.EcdsaSecp256k1 )]
    public async Task SignIssuesEndEntityCertificate( KeyType caType, KeyType leafType )
    {
        var ct = TestContext.Current.CancellationToken;
        var (p, caKey, caCsr) = await CreateCsrAsync( caType, "Issuing CA", ct: ct );
        var ca = await X509.SelfSignAsync( p, caKey, caCsr, cancellationToken: ct );

        var leafKey = await p.CreateKeyPairAsync( new KeyCreationOptions() { KeyName = "leaf", KeyType = leafType }, ct );
        var leafCsr = await CsrSigner.CreateAsync( p, leafKey, new CsrData() { CommonName = "Leaf", Organization = "Andalus" }, cancellationToken: ct );

        var cert = await X509.SignAsync( p, caKey, ca, leafCsr, 10, cancellationToken: ct );

        Assert.Equal( ca.SubjectDN.ToString(), cert.IssuerDN.ToString() );
        Assert.Contains( "CN=Leaf", cert.SubjectDN.ToString() );
        Assert.Equal( -1, cert.GetBasicConstraints() );
        AssertValidity( cert, 10 );

        // Issued by the CA's key, for the CSR's key
        cert.Verify( ca.GetPublicKey() );
        Assert.Equal( leafCsr.GetPublicKey(), cert.GetPublicKey() );

        // Authority key id points at the CA's subject key id
        var aki = AuthorityKeyIdentifier.GetInstance( X509ExtensionUtilities.FromExtensionValue( cert.GetExtensionValue( X509Extensions.AuthorityKeyIdentifier ) ) );
        Assert.Equal( SubjectKeyId( ca ), aki.KeyIdentifier.GetOctets() );
        Assert.NotNull( SubjectKeyId( cert ) );

        // Signature algorithm follows the CA's key, not the leaf's
        var expectedFamily = caType.Family() == KeyFamily.Rsa ? "1.2.840.113549.1.1." : "1.2.840.10045.4.3.";
        Assert.StartsWith( expectedFamily, cert.SigAlgOid );
    }


    /// <summary />
    [Fact]
    public async Task SignUsesRequestedHash()
    {
        var ct = TestContext.Current.CancellationToken;
        var (p, caKey, caCsr) = await CreateCsrAsync( KeyType.Rsa2048, "CA", ct: ct );
        var ca = await X509.SelfSignAsync( p, caKey, caCsr, cancellationToken: ct );
        var (_, _, leafCsr) = await CreateCsrAsync( KeyType.EcdsaP256, "Leaf", p, ct );

        var cert = await X509.SignAsync( p, caKey, ca, leafCsr, hashAlgorithm: HashAlgorithmName.SHA512, cancellationToken: ct );

        Assert.Equal( PkcsObjectIdentifiers.Sha512WithRsaEncryption.Id, cert.SigAlgOid );
        cert.Verify( ca.GetPublicKey() );
    }


    /// <summary />
    [Fact]
    public async Task ModifyCallbackIsApplied()
    {
        var ct = TestContext.Current.CancellationToken;
        var (p, key, csr) = await CreateCsrAsync( KeyType.EcdsaP256, "Modified", ct: ct );

        void Modify( X509V3CertificateGenerator g )
            => g.AddExtension( X509Extensions.KeyUsage, true, new KeyUsage( KeyUsage.DigitalSignature ) );

        var root = await X509.SelfSignAsync( p, key, csr, modify: Modify, cancellationToken: ct );
        var leaf = await X509.SignAsync( p, key, root, csr, modify: Modify, cancellationToken: ct );

        Assert.True( root.GetKeyUsage()![ 0 ] );
        Assert.True( leaf.GetKeyUsage()![ 0 ] );
    }


    /// <summary />
    [Fact]
    public async Task RequestedExtensionsAreCarriedOver()
    {
        var ct = TestContext.Current.CancellationToken;
        var p = new MemoryCryptoProvider();
        var key = await p.CreateKeyPairAsync( new KeyCreationOptions() { KeyName = "san", KeyType = KeyType.EcdsaP256 }, ct );

        var extensions = new X509ExtensionsGenerator();
        extensions.AddExtension( X509Extensions.SubjectAlternativeName, false, new GeneralNames( new GeneralName( GeneralName.DnsName, "example.com" ) ) );

        var csr = await CsrSigner.CreateAsync( p, key, new CsrData()
        {
            CommonName = "SAN",
            Attributes = new DerSet( new AttributePkcs( PkcsObjectIdentifiers.Pkcs9AtExtensionRequest, new DerSet( extensions.Generate() ) ) ),
        }, cancellationToken: ct );

        var root = await X509.SelfSignAsync( p, key, csr, cancellationToken: ct );
        var leaf = await X509.SignAsync( p, key, root, csr, cancellationToken: ct );

        foreach ( var cert in new[] { root, leaf } )
        {
            var san = Assert.Single( cert.GetSubjectAlternativeNames() );
            Assert.Equal( "example.com", san[ 1 ] );
        }
    }


    /// <summary />
    [Fact]
    public async Task TamperedCsrIsRejected()
    {
        var ct = TestContext.Current.CancellationToken;
        var (p, key, csr) = await CreateCsrAsync( KeyType.Rsa2048, "Tampered", ct: ct );
        var root = await X509.SelfSignAsync( p, key, csr, cancellationToken: ct );

        var bytes = csr.GetEncoded();
        bytes[ ^1 ] ^= 0x01;
        var tampered = new Pkcs10CertificationRequest( bytes );

        await Assert.ThrowsAsync<InvalidOperationException>( () => X509.SelfSignAsync( p, key, tampered, cancellationToken: ct ) );
        await Assert.ThrowsAsync<InvalidOperationException>( () => X509.SignAsync( p, key, root, tampered, cancellationToken: ct ) );
    }


    /// <summary />
    private static async Task<(ICryptoProvider Provider, KeyReference Key, Pkcs10CertificationRequest Csr)> CreateCsrAsync(
        KeyType keyType, string commonName, ICryptoProvider? provider = null, CancellationToken ct = default )
    {
        var p = provider ?? new MemoryCryptoProvider();
        var key = await p.CreateKeyPairAsync( new KeyCreationOptions() { KeyName = commonName, KeyType = keyType }, ct );
        var csr = await CsrSigner.CreateAsync( p, key, new CsrData() { CommonName = commonName }, cancellationToken: ct );

        return (p, key, csr);
    }


    /// <summary />
    private static byte[]? SubjectKeyId( X509Certificate cert )
    {
        var value = cert.GetExtensionValue( X509Extensions.SubjectKeyIdentifier );

        return value is null ? null : SubjectKeyIdentifier.GetInstance( X509ExtensionUtilities.FromExtensionValue( value ) ).GetKeyIdentifier();
    }


    /// <summary />
    private static void AssertValidity( X509Certificate cert, int days )
    {
        var now = DateTime.UtcNow;

        Assert.InRange( cert.NotBefore, now.AddMinutes( -5 ), now.AddMinutes( 1 ) );
        Assert.InRange( cert.NotAfter, now.AddDays( days ).AddMinutes( -5 ), now.AddDays( days ).AddMinutes( 1 ) );
    }
}
