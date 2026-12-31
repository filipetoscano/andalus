using System.Security.Cryptography;

namespace Andalus.Cryptography.Xml.Internals;

/// <summary>
/// ECDSA key which records the hash that SignedXml asks it to sign.
/// </summary>
internal sealed class HashCapturingEcdsa : ECDsa, IHashCapture
{
    /// <inheritdoc />
    public byte[]? Hash { get; private set; }


    /// <summary>
    /// Initializes a new instance of the <see cref="HashCapturingEcdsa" /> class.
    /// </summary>
    /// <param name="key">Key reference.</param>
    public HashCapturingEcdsa( KeyReference key )
    {
        LegalKeySizesValue =
        [
            new KeySizes( 256, 256, 0 ),
            new KeySizes( 384, 384, 0 ),
            new KeySizes( 521, 521, 0 ),
        ];

        KeySize = key.KeyType switch
        {
            KeyType.EcdsaP256 => 256,
            KeyType.EcdsaP384 => 384,
            KeyType.EcdsaP521 => 521,
            KeyType.EcdsaSecp256k1 => 256,
            _ => throw new ArgumentException( $"Unsupported key type: {key.KeyType}", nameof( key ) )
        };
    }


    /// <inheritdoc />
    public override byte[] SignHash( byte[] hash )
    {
        this.Hash = hash;

        // Placeholder: replaced by the provider's signature
        return [];
    }


    /// <inheritdoc />
    public override ECParameters ExportParameters( bool includePrivateParameters )
        => throw new NotSupportedException( "HSM keys are not exportable." );


    /// <inheritdoc />
    public override ECParameters ExportExplicitParameters( bool includePrivateParameters )
        => throw new NotSupportedException( "HSM keys are not exportable." );


    /// <inheritdoc />
    public override void ImportParameters( ECParameters parameters )
        => throw new NotSupportedException();


    /// <inheritdoc />
    public override void GenerateKey( ECCurve curve )
        => throw new NotSupportedException();


    /// <inheritdoc />
    public override bool VerifyHash( byte[] hash, byte[] signature )
        => throw new NotSupportedException( "Use VerifyHashAsync on the provider." );
}
