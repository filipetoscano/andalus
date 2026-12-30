`Andalus.Cryptography.GoogleKms`
===============================================================================

[![NuGet](https://img.shields.io/nuget/v/Andalus.Cryptography.GoogleKms.svg?label=NuGet&logo=nuget)](https://www.nuget.org/packages/Andalus.Cryptography.GoogleKms/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](https://opensource.org/licenses/MIT)

(GCP) Google Cloud Platform (KMS) Key Management Service provider for
`Andalus.Cryptography` HSM abstraction.


Install
-------------------------------------------------------------------------------

```bash
dotnet add package Andalus.Cryptography.GoogleKms
```


Hash algorithms
-------------------------------------------------------------------------------

Google Cloud KMS binds the hash to the key version algorithm. Keys are created
for `KeyCreationOptions.HashAlgorithm`, or the key type default when not given:

| Key type         | Hash                    | Algorithm                               |
|------------------|-------------------------|-----------------------------------------|
| `EcdsaP256`      | SHA-256                 | `EC_SIGN_P256_SHA256`                   |
| `EcdsaP384`      | SHA-384                 | `EC_SIGN_P384_SHA384`                   |
| `EcdsaSecp256k1` | SHA-256                 | `EC_SIGN_SECP256K1_SHA256`              |
| `Rsa2048`        | SHA-256                 | `RSA_SIGN_PKCS1_2048_SHA256`            |
| `Rsa3072`        | SHA-256                 | `RSA_SIGN_PKCS1_3072_SHA256`            |
| `Rsa4096`        | SHA-256 (default)       | `RSA_SIGN_PKCS1_4096_SHA256`            |
| `Rsa4096`        | SHA-512                 | `RSA_SIGN_PKCS1_4096_SHA512`            |

Any other pair, and `EcdsaP521`, is rejected before calling the service.

The algorithm of an existing key version is read from the service with
`GetPublicKey` (once per version, then cached; it needs the
`cloudkms.cryptoKeyVersions.viewPublicKey` permission, as in `roles/cloudkms.signerVerifier`),
so keys created outside this library are handled from their real algorithm,
not from the key type in the key reference:

* `RSA_SIGN_RAW_PKCS1_*` keys accept any hash: the provider sends the DER `DigestInfo`.
* `RSA_SIGN_PSS_*` keys are rejected: only PKCS#1 v1.5 RSA signatures are supported.
* A key reference whose key type does not match the key version is rejected.
