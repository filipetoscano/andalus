using Azure.Core;

namespace Andalus.Cryptography.KeyVault;

/// <summary />
public class KeyVaultCryptoProviderOptions
{
    /// <summary />
    public required Uri VaultId { get; init; }

    /// <summary />
    public TokenCredential? TokenCredential { get; set; }

    /// <summary>
    /// Name of the Key Exchange Key (KEK) in the vault, for "Bring Your Own
    /// Key" imports. When set, <see cref="KeyVaultCryptoProvider.ImportKeyPairAsync" />
    /// wraps the private key for the vault's HSM, so Key Vault never receives
    /// it in plaintext, and the imported key is always HSM-protected.
    /// </summary>
    /// <remarks>
    /// The KEK must already exist: an <c>RSA-HSM</c> key whose only operation
    /// is <c>import</c>, which needs Key Vault Premium or Managed HSM. Its
    /// latest version is used. The provider never creates it.
    /// </remarks>
    public string? KeyExchangeKeyName { get; init; }
}
