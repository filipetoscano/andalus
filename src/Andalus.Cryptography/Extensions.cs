using Org.BouncyCastle.Crypto.EC;
using Org.BouncyCastle.Math;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Andalus.Cryptography;

/// <summary />
public static class Extensions
{
    /// <summary />
    public static X509Certificate2 ToX509Certificate2( this Org.BouncyCastle.X509.X509Certificate value )
    {
        return X509CertificateLoader.LoadCertificate( value.GetEncoded() );
    }


    /// <summary />
    public static KeyFamily Family( this KeyType keyType )
    {
        return keyType switch
        {
            KeyType.EcdsaP256 => KeyFamily.Ecdsa,
            KeyType.EcdsaP384 => KeyFamily.Ecdsa,
            KeyType.EcdsaP521 => KeyFamily.Ecdsa,
            KeyType.EcdsaSecp256k1 => KeyFamily.Ecdsa,

            KeyType.Rsa2048 => KeyFamily.Rsa,
            KeyType.Rsa3072 => KeyFamily.Rsa,
            KeyType.Rsa4096 => KeyFamily.Rsa,

            _ => throw new NotSupportedException( $"No mapping for key type '{keyType}'" ),
        };
    }


    /// <summary />
    public static BigInteger CurveOrder( this KeyType keyType )
    {
        var curveName = keyType switch
        {
            KeyType.EcdsaP256 => "P-256",
            KeyType.EcdsaP384 => "P-384",
            KeyType.EcdsaP521 => "P-521",
            KeyType.EcdsaSecp256k1 => "secp256k1",
            _ => throw new NotSupportedException()
        };

        return CustomNamedCurves.GetByName( curveName ).N;
    }


    /// <summary>
    /// Gets the default hash algorithm for a key type.
    /// </summary>
    /// <remarks>
    /// For ECDSA, the hash matches the curve size. For RSA, SHA-256 is used for
    /// every key size: RSA-3072 provides ~128-bit security, which SHA-256
    /// already matches, and SHA-256 is what CAs and signature profiles expect.
    /// </remarks>
    public static HashAlgorithmName DefaultHashAlgorithm( this KeyType keyType )
    {
        return keyType switch
        {
            KeyType.EcdsaP256 or KeyType.EcdsaSecp256k1 => HashAlgorithmName.SHA256,
            KeyType.EcdsaP384 => HashAlgorithmName.SHA384,
            KeyType.EcdsaP521 => HashAlgorithmName.SHA512,

            KeyType.Rsa2048 or KeyType.Rsa3072 or KeyType.Rsa4096 => HashAlgorithmName.SHA256,

            _ => throw new NotSupportedException( $"Key type '{keyType}' is not supported." )
        };
    }


    /// <summary>
    /// Resolves the hash algorithm to sign with: the requested one when given,
    /// otherwise the one the provider requires for the key, otherwise the key
    /// type default.
    /// </summary>
    /// <exception cref="ArgumentException">
    /// The requested hash algorithm differs from the one the provider requires
    /// for the key.
    /// </exception>
    public static async ValueTask<HashAlgorithmName> ResolveHashAlgorithmAsync(
        this ICryptoProvider provider,
        KeyReference key,
        HashAlgorithmName? requested = null,
        CancellationToken cancellationToken = default )
    {
        var required = await provider.GetRequiredHashAlgorithmAsync( key, cancellationToken ).ConfigureAwait( false );

        if ( requested.HasValue == true && string.IsNullOrEmpty( requested.Value.Name ) == false )
        {
            if ( required.HasValue == true && required.Value != requested.Value )
                throw new ArgumentException( $"Key '{key}' requires hash algorithm {required.Value.Name}, but {requested.Value.Name} was requested.", nameof( requested ) );

            return requested.Value;
        }

        return required ?? key.KeyType.DefaultHashAlgorithm();
    }


    /// <summary>
    /// Resolves the hash algorithm which a key being created or imported must
    /// be able to sign with: <see cref="KeyCreationOptions.HashAlgorithm" /> when
    /// given, otherwise the key type default.
    /// </summary>
    /// <exception cref="NotSupportedException">
    /// The hash algorithm is not SHA-256, SHA-384 or SHA-512.
    /// </exception>
    public static HashAlgorithmName ResolveHashAlgorithm( this KeyCreationOptions options )
    {
        var han = options.HashAlgorithm is { Name.Length: > 0 } requested
            ? requested
            : options.KeyType.DefaultHashAlgorithm();

        if ( han.Name is not ( "SHA256" or "SHA384" or "SHA512" ) )
            throw new NotSupportedException( $"Hash algorithm '{han.Name}' is not supported: use SHA256, SHA384 or SHA512." );

        return han;
    }
}
