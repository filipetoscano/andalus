using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Parameters;
using System.Security.Cryptography;

namespace Andalus.Cryptography.Internal;

/// <summary>
/// Prepares private key material for import into a cloud KMS.
/// </summary>
internal static class KeyWrapping
{
    /// <summary>
    /// Converts the private key in <paramref name="keyPair" /> to unencrypted
    /// PKCS#8 DER, the format cloud KMS imports expect.
    /// </summary>
    /// <remarks>
    /// Accepts SEC1 (<c>EC PRIVATE KEY</c>), PKCS#1 (<c>RSA PRIVATE KEY</c>)
    /// and PKCS#8 (<c>PRIVATE KEY</c>) PEM.
    /// </remarks>
    internal static byte[] ToPkcs8Der( KeyPair keyPair )
    {
        using var key = CreateKey( keyPair.KeyType );
        key.ImportFromPem( keyPair.PrivatePem );

        return key.ExportPkcs8PrivateKey();
    }


    /// <summary>
    /// Returns the DER SubjectPublicKeyInfo of the private key in
    /// <paramref name="keyPair" />, after checking that it matches the
    /// key pair's public key.
    /// </summary>
    /// <exception cref="ArgumentException">The two halves of the key pair do not match.</exception>
    internal static byte[] GetMatchingPublicKey( KeyPair keyPair )
    {
        using var privateKey = CreateKey( keyPair.KeyType );
        privateKey.ImportFromPem( keyPair.PrivatePem );

        using var publicKey = CreateKey( keyPair.KeyType );
        publicKey.ImportFromPem( keyPair.PublicPem );

        // Re-export both, so that encoding differences do not matter
        var spki = privateKey.ExportSubjectPublicKeyInfo();

        if ( spki.AsSpan().SequenceEqual( publicKey.ExportSubjectPublicKeyInfo() ) == false )
            throw new ArgumentException( "The public key does not belong to the private key.", nameof( keyPair ) );

        return spki;
    }


    /// <summary>
    /// Wraps key material with the PKCS#11 <c>CKM_RSA_AES_KEY_WRAP</c> scheme,
    /// using SHA-256 for OAEP and MGF1.
    /// </summary>
    internal static byte[] RsaAesKeyWrap( byte[] keyMaterial, RSA wrappingKey )
    {
        return RsaAesKeyWrap( keyMaterial, wrappingKey, RSAEncryptionPadding.OaepSHA256 );
    }


    /// <summary>
    /// Wraps key material with the PKCS#11 <c>CKM_RSA_AES_KEY_WRAP</c> scheme.
    /// </summary>
    /// <remarks>
    /// <list type="number">
    ///   <item>Generates an ephemeral AES-256 key.</item>
    ///   <item>Wraps the key material with AES Key Wrap with Padding (RFC 5649).</item>
    ///   <item>Encrypts the AES key with <paramref name="wrappingKey" />, using <paramref name="padding" />.</item>
    ///   <item>Returns <c>[encrypted AES key][AES-wrapped key material]</c>.</item>
    /// </list>
    /// With OAEP-SHA256, this is AWS KMS <c>RSA_AES_KEY_WRAP_SHA_256</c> and
    /// Google Cloud KMS <c>RSA_OAEP_*_SHA256_AES_256</c>. Azure Key Vault BYOK
    /// uses OAEP-SHA1.
    /// </remarks>
    internal static byte[] RsaAesKeyWrap( byte[] keyMaterial, RSA wrappingKey, RSAEncryptionPadding padding )
    {
        var aesKey = RandomNumberGenerator.GetBytes( 32 );

        try
        {
            var encryptedAesKey = wrappingKey.Encrypt( aesKey, padding );

            // RFC 5649 handles arbitrary-length input (PKCS#8 is not guaranteed 8-byte aligned)
            var engine = new AesWrapPadEngine();
            engine.Init( true, new KeyParameter( aesKey ) );

            var wrappedKeyMaterial = engine.Wrap( keyMaterial, 0, keyMaterial.Length );

            var result = new byte[ encryptedAesKey.Length + wrappedKeyMaterial.Length ];
            encryptedAesKey.CopyTo( result, 0 );
            wrappedKeyMaterial.CopyTo( result, encryptedAesKey.Length );

            return result;
        }
        finally
        {
            CryptographicOperations.ZeroMemory( aesKey );
        }
    }


    /// <summary />
    private static AsymmetricAlgorithm CreateKey( KeyType keyType )
    {
        return keyType.Family() == KeyFamily.Ecdsa
            ? ECDsa.Create()
            : RSA.Create();
    }
}
