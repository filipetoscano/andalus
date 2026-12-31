using System.Security.Cryptography;

namespace Andalus.Cryptography.Xml.Internals;

/// <summary>
/// RSA key which records the hash that SignedXml asks it to sign.
/// </summary>
/// <remarks>
/// SignedXml expects RSA signatures in PKCS#1 v1.5 format.
/// </remarks>
internal sealed class HashCapturingRsa : RSA, IHashCapture
{
    /// <inheritdoc />
    public byte[]? Hash { get; private set; }


    /// <summary>
    /// Initializes a new instance of the <see cref="HashCapturingRsa" /> class.
    /// </summary>
    /// <param name="key">Key reference.</param>
    public HashCapturingRsa( KeyReference key )
    {
        LegalKeySizesValue = [ new KeySizes( 2048, 4096, 1024 ) ];
        KeySize = key.KeyType switch
        {
            KeyType.Rsa2048 => 2048,
            KeyType.Rsa3072 => 3072,
            KeyType.Rsa4096 => 4096,
            _ => throw new ArgumentException( $"Unsupported key type: {key.KeyType}", nameof( key ) )
        };
    }


    /// <inheritdoc />
    public override byte[] SignHash(
        byte[] hash,
        HashAlgorithmName hashAlgorithm,
        RSASignaturePadding padding )
    {
        if ( padding != RSASignaturePadding.Pkcs1 )
            throw new NotSupportedException( $"Unsupported padding: {padding}" );

        this.Hash = hash;

        // Placeholder: replaced by the provider's signature
        return [];
    }


    /// <inheritdoc />
    public override RSAParameters ExportParameters( bool includePrivateParameters )
        => throw new NotSupportedException( "HSM keys are not exportable." );


    /// <inheritdoc />
    public override void ImportParameters( RSAParameters parameters )
        => throw new NotSupportedException();


    /// <inheritdoc />
    public override bool VerifyHash(
        byte[] hash, byte[] signature,
        HashAlgorithmName hashAlgorithm,
        RSASignaturePadding padding )
        => throw new NotSupportedException( "Use VerifyHashAsync on the provider." );
}
