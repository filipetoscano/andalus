Andalus.Cryptography
===============================================================================

[![CI](https://github.com/filipetoscano/andalus/actions/workflows/ci.yml/badge.svg)](https://github.com/filipetoscano/andalus/actions)
[![NuGet](https://img.shields.io/nuget/v/andalus.cryptography.svg?label=NuGet&logo=nuget)](https://www.nuget.org/packages/Andalus.Cryptography/)
[![codecov](https://codecov.io/github/filipetoscano/andalus/branch/master/graph/badge.svg?token=AUZO88V5IU)](https://codecov.io/github/filipetoscano/andalus)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](https://opensource.org/licenses/MIT)

Sign and verify with keys held in an HSM or cloud KMS, through one .NET
interface: `ICryptoProvider`. Private keys never leave the HSM. XML-DSig,
and XAdES signing are built on top, so documents can be signed with any
of the providers below.

> ⚠️ Pre-1.0: the API may still change between versions.


Packages
-------------------------------------------------------------------------------

| Package                           | NuGet | Description
|-----------------------------------|-------|-----------------------------------
| `Andalus.Cryptography`            | ✓     | `ICryptoProvider`, CSRs and certificates; memory and file providers for tests
| `Andalus.Cryptography.AwsKms`     | ✓     | [AWS KMS](https://aws.amazon.com/kms/)
| `Andalus.Cryptography.GoogleKms`  | ✓     | [Google Cloud KMS](https://cloud.google.com/kms/docs)
| `Andalus.Cryptography.KeyVault`   | ✓     | [Azure Key Vault](https://azure.microsoft.com/products/key-vault)
| `Andalus.Cryptography.Pkcs11`     |       | Any [PKCS#11](https://docs.oasis-open.org/pkcs11/) token (e.g. Thales CADP)
| `Andalus.Cryptography.BouncyHsm`  |       | [BouncyHsm](https://github.com/harrison314/BouncyHsm), an HSM simulator for development and tests
| `Andalus.Cryptography.ThalesCadp` |       | [Thales CADP](https://cpl.thalesgroup.com/encryption/application-data-protection) for C, keys in CipherTrust Manager
| `Andalus.Cryptography.Xml`        | ✓     | XML-DSig and XAdES (TS 101 903, EN 319 132-1): enveloped, enveloping, detached; streaming for large documents

Each package has its own README, with configuration and behaviour details.


Quick start
-------------------------------------------------------------------------------

```csharp
ICryptoProvider provider = new MemoryCryptoProvider(); // or any provider above

var key = await provider.CreateKeyPairAsync( new KeyCreationOptions()
{
    KeyName = "invoices",
    KeyType = KeyType.EcdsaP256,
} );

var hash = SHA256.HashData( data );
var signature = ( await provider.SignHashAsync( key, hash, HashAlgorithmName.SHA256 ) ).Signature;
var isValid = await provider.VerifyHashAsync( key, hash, signature, HashAlgorithmName.SHA256 );
```

Signing an XML document with the same key:

```csharp
var signed = await XmlDigSig.SignAsync( SignatureType.Enveloped, document, provider, key, HashAlgorithmName.SHA256, new XmlDigSigOptions()
{
    Certificate = certificate,
    AddKeyInfo = KeyInfoPart.Certificate,
} );

var isValid = XmlDigSig.VerifyAll( signed, certificate ); // a trusted certificate: see Security
```


Providers
-------------------------------------------------------------------------------

| Provider     | RSA 2048–4096 | ECDSA P-256/384/521, secp256k1 | Import | Key id
|--------------|---------------|--------------------------------|--------|---------------------
| Memory, File | ✓             | ✓                              | ✓      | key name
| AWS KMS      | ✓             | ✓                              | ✓      | key ARN
| Google KMS   | ✓             | ✓ (hash bound to key)          | ✓      | key version name
| Key Vault    | ✓             | ✓ (hash paired with curve)     | ✓      | key URI
| PKCS#11      | ✓             | ✓                              |        | hex `CKA_ID`, or `CKA_LABEL`
| Thales CADP  | ✓             |                                |        | CipherTrust key name


Command line
-------------------------------------------------------------------------------

`tools/Andalus.Cli` has commands for keys (`key create|get|import|remove|sign|verify`),
CSRs, certificates, hashes, and signing and verifying XML and UBL documents.


Security
-------------------------------------------------------------------------------

* Verify XML signatures against a **trusted certificate**. Without one, a valid
  result proves the document was not changed, not who signed it.
* XML signatures with an XPath transform, which includes every UBL signature, are
  valid only when you allow that XPath: see `allowedXPaths` in `XmlDigSig.Verify`.
* Read signed content from the verification result, not from the document: from
  `VerifySignatureResult.SignedDocument` for enveloped and detached signatures, and
  `SignedObject` for enveloping ones. Other content may not be signed.
* The memory and file providers keep private keys in memory and on disk: they are
  for development and tests.


Building
-------------------------------------------------------------------------------

* .NET 10 SDK, the version pinned in `global.json`
* `cicd/ci.sh` runs the same build, `dotnet format` check and tests as CI.

Tests against real services skip unless configured:

| Tests        | Enabled by
|--------------|-----------------------------------------------------------
| PKCS#11      | A BouncyHsm server (`BOUNCYHSM_URL`, default `http://localhost:5000/`)
| AWS KMS      | `AWS_PROFILE`
| Key Vault    | `AZURE_KEYVAULT`
| Thales CADP  | `CADP_USERNAME`, `CADP_PASSWORD` (see its README)


Pre-requisites
-------------------------------------------------------------------------------

* [.NET 10](https://dotnet.microsoft.com/en-us/download/dotnet/10.0)


License
-------------------------------------------------------------------------------

[MIT](LICENSE)
