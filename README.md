Andalus.Cryptography
===============================================================================

[![CI](https://github.com/filipetoscano/andalus/workflows/CI/badge.svg)](https://github.com/filipetoscano/andalus/actions)
[![NuGet](https://img.shields.io/nuget/v/andalus.cryptography.svg?label=NuGet&logo=nuget)](https://www.nuget.org/packages/Andalus.Cryptography/)
[![codecov](https://codecov.io/github/filipetoscano/andalus/branch/master/graph/badge.svg?token=AUZO88V5IU)](https://codecov.io/github/filipetoscano/andalus)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](https://opensource.org/licenses/MIT)

.NET HSM abstraction library.


| Name                             | Description
|----------------------------------|-------------------------------------------
| `Andalus.Cryptography`           | Abstractions, implementation of test HSM
| `Andalus.Cryptography.AwsKms`    | Provider for [AWS Key Management Service](https://aws.amazon.com/kms/)
| `Andalus.Cryptography.BouncyHsm` | Provider for [BouncyHSM](https://github.com/harrison314/BouncyHsm), a software simulator of HSM
| `Andalus.Cryptography.GoogleKms` | Provider for [Google Key Management Service](https://docs.cloud.google.com/kms/docs)
| `Andalus.Cryptography.KeyVault`  | Provider for [Azure KeyVault](https://azure.microsoft.com/en-us/products/key-vault)
| `Andalus.Cryptography.Pkcs11`    | Provider for PKCS#11
| `Andalus.Cryptography.ThalesCadp`| Provider for [Thales CADP](https://cpl.thalesgroup.com/encryption/application-data-protection)
| `Andalus.Cryptography.Xml`       | XmlDigSig which defers signing to HSM provider
| `Andalus.Xml.Ubl`                | UBL XML helpers


Pre-requisites
-------------------------------------------------------------------------------

* [.NET 10](https://dotnet.microsoft.com/en-us/download/dotnet/10.0)
