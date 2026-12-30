using System.Security.Cryptography;

namespace Andalus.Cryptography;

/// <summary>
/// Describes how to create a new key pair.
/// </summary>
public sealed class KeyCreationOptions
{
    /// <summary />
    public required KeyType KeyType { get; init; }

    /// <summary>
    /// Hash algorithm which the key must be able to sign with. When <c>null</c>,
    /// the key type default is used (see <see cref="Extensions.DefaultHashAlgorithm" />).
    /// </summary>
    /// <remarks>
    /// This is a compatibility requirement, not a restriction. Providers which bind
    /// the hash to the key (Google Cloud KMS) create the key for this hash; providers
    /// which pair a hash with the key (Azure Key Vault ECDSA curves) reject a
    /// mismatch at creation; and providers which accept any hash on each signature
    /// (AWS KMS, PKCS#11, file and memory stores) only check that the hash is
    /// supported. On the latter, the key can still sign with other hashes.
    /// </remarks>
    public HashAlgorithmName? HashAlgorithm { get; init; }

    /// <summary>
    /// Logical name / alias for the key inside the HSM.
    /// </summary>
    public required string KeyName { get; init; }

    /// <summary>
    /// Whether the private key should be hardware protected.
    /// </summary>
    /// <remarks>
    /// Not applicable for all providers.
    /// </remarks>
    public bool HardwareProtected { get; set; }

    /// <summary>
    /// Whether the private key can be exported.
    /// </summary>
    /// <remarks>
    /// Most production HSMs should set this to false.
    /// </remarks>
    public bool Exportable { get; init; } = false;

    /// <summary>
    /// Optional expiry. Null means no automatic rotation.
    /// </summary>
    public DateTimeOffset? MomentExpiry { get; init; }

    /// <summary>
    /// Vendor-specific metadata (tags, policies, etc.).
    /// </summary>
    public Dictionary<string, string> Tags { get; init; } = new Dictionary<string, string>();
}
