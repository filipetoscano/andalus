using System.Security.Cryptography;

namespace Andalus.Cryptography.KeyVault.Tests;

/// <summary>
/// Checks which run before any call to Key Vault: no vault needed.
/// </summary>
public class HashAlgorithmTest
{
    /// <summary />
    [Theory]
    [InlineData( KeyType.EcdsaP256, "SHA384" )]
    [InlineData( KeyType.EcdsaP384, "SHA256" )]
    [InlineData( KeyType.EcdsaP521, "SHA256" )]
    [InlineData( KeyType.EcdsaSecp256k1, "SHA512" )]
    public async Task CreateAndImportRejectCurveHashMismatch( KeyType keyType, string hash )
    {
        var ct = TestContext.Current.CancellationToken;
        var p = Create();

        var options = new KeyCreationOptions()
        {
            KeyName = "k",
            KeyType = keyType,
            HashAlgorithm = new HashAlgorithmName( hash ),
        };

        await Assert.ThrowsAsync<ArgumentOutOfRangeException>( () => p.CreateKeyPairAsync( options, ct ) );
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>( () => p.ImportKeyPairAsync( options, KeyPair.CreateKey( keyType ), ct ) );
    }


    /// <summary />
    [Theory]
    [InlineData( KeyType.EcdsaP256, "SHA256" )]
    [InlineData( KeyType.EcdsaP384, "SHA384" )]
    [InlineData( KeyType.EcdsaP521, "SHA512" )]
    [InlineData( KeyType.EcdsaSecp256k1, "SHA256" )]
    [InlineData( KeyType.Rsa2048, null )]
    [InlineData( KeyType.Rsa4096, null )]
    public async Task RequiredHashAlgorithm( KeyType keyType, string? expected )
    {
        ICryptoProvider p = Create();
        var key = new KeyReference() { KeyId = "https://example.vault.azure.net/keys/k/v", KeyType = keyType };

        var required = await p.GetRequiredHashAlgorithmAsync( key, TestContext.Current.CancellationToken );

        Assert.Equal( expected, required?.Name );
    }


    /// <summary />
    private static KeyVaultCryptoProvider Create()
    {
        return new KeyVaultCryptoProvider( new KeyVaultCryptoProviderOptions()
        {
            VaultId = new Uri( "https://example.vault.azure.net/" ),
        } );
    }
}
