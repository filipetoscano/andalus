`Andalus.Cryptography`
===============================================================================

[![NuGet](https://img.shields.io/nuget/v/Andalus.Cryptography.svg?label=NuGet&logo=nuget)](https://www.nuget.org/packages/Andalus.Cryptography/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](https://opensource.org/licenses/MIT)


Install
-------------------------------------------------------------------------------

```bash
dotnet add package Andalus.Cryptography
```


Hash algorithms
-------------------------------------------------------------------------------

The hash used to sign is chosen per signature, and is independent of the RSA
key size. When none is given, it is resolved in this order:

1. the hash the provider requires for the key, if any (see `ICryptoProvider.GetRequiredHashAlgorithmAsync`);
2. the key type default (`KeyType.DefaultHashAlgorithm()`): SHA-256 for every RSA key size,
   and the curve's hash for ECDSA (P-256 and secp256k1: SHA-256, P-384: SHA-384, P-521: SHA-512).

`CsrSigner.CreateAsync`, `X509.SelfSignAsync` and `X509.SignAsync` take an optional
`hashAlgorithm` to override the default.

When creating or importing a key, `KeyCreationOptions.HashAlgorithm` states which
hash the key must be able to sign with (SHA-256, SHA-384 or SHA-512). It is a
compatibility requirement, not a restriction:

| Provider                         | Effect                                                   |
|----------------------------------|----------------------------------------------------------|
| Google Cloud KMS                 | Picks the key version algorithm, which binds the hash.   |
| Azure Key Vault                  | ECDSA: rejects a hash which does not match the curve.    |
| AWS KMS, PKCS#11, file / memory  | Checks the hash is supported; any hash can still be used. |
