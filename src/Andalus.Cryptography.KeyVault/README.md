`Andalus.Cryptography.KeyVault`
===============================================================================

[![NuGet](https://img.shields.io/nuget/v/Andalus.Cryptography.KeyVault.svg?label=NuGet&logo=nuget)](https://www.nuget.org/packages/Andalus.Cryptography.KeyVault/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](https://opensource.org/licenses/MIT)

Azure Key Vault provider for `Andalus.Cryptography` HSM abstraction.


Install
-------------------------------------------------------------------------------

```bash
dotnet add package Andalus.Cryptography.KeyVault
```


Hash algorithms
-------------------------------------------------------------------------------

RSA keys sign with any of SHA-256, SHA-384 or SHA-512, whatever the key size.

ECDSA keys follow RFC 7518 (JWA), where each curve is paired with one hash:
P-256 and secp256k1 with SHA-256, P-384 with SHA-384, and P-521 with SHA-512.
Creating or importing an ECDSA key with a different `KeyCreationOptions.HashAlgorithm`,
or signing with a different hash, is rejected before calling Key Vault.


Import
-------------------------------------------------------------------------------

By default, `ImportKeyPairAsync` sends the private key to Key Vault as a JSON
Web Key: it is protected by TLS only, so the service receives it in plaintext.

With `KeyExchangeKeyName`, the import uses "Bring Your Own Key" instead: the
private key is wrapped with the vault's Key Exchange Key (KEK), and only the
vault's HSM can unwrap it.

```csharp
var provider = new KeyVaultCryptoProvider( new KeyVaultCryptoProviderOptions()
{
    VaultId = new Uri( "https://my-vault.vault.azure.net/" ),
    KeyExchangeKeyName = "andalus-kek",
} );
```

The KEK must already exist: the provider never creates it, so the application
needs only the `get` and `import` key permissions. Create it once, in Key Vault
Premium or Managed HSM:

```bash
az keyvault key create --vault-name my-vault --name andalus-kek --kty RSA-HSM --size 3072 --ops import
```

* The latest version of the KEK is used, and it must be an `RSA-HSM` key with
  `import` as its only operation, enabled and not expired.
* One KEK serves any number of imports: each import wraps the key with a fresh
  AES key.
* The private key is wrapped as the BYOK specification describes:
  `CKM_RSA_AES_KEY_WRAP` with RSA-OAEP-SHA1, over the PKCS#8 private key.
* The imported key is always HSM-protected, whatever
  `KeyCreationOptions.HardwareProtected` says.
* The key pair's public key must belong to its private key, and the public key
  of the imported key must match it.

The specification expects an on-premises HSM to do the wrapping; this provider
wraps in software, so the private key is in plaintext in the application's
memory, though never in Key Vault's.

In the command line, set `ANDALUS_KEYVAULT_KEK` to the KEK name.
