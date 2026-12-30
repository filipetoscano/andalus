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
