`Andalus.Cryptography.ThalesCadp`
===============================================================================

[![NuGet](https://img.shields.io/nuget/v/Andalus.Cryptography.ThalesCadp.svg?label=NuGet&logo=nuget)](https://www.nuget.org/packages/Andalus.Cryptography.ThalesCadp/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](https://opensource.org/licenses/MIT)

Thales (CADP) CipherTrust Application Data Protection provider for
`Andalus.Cryptography` HSM abstraction.


Install
-------------------------------------------------------------------------------

```bash
dotnet add package Andalus.Cryptography.ThalesCadp
```

The provider uses the PKCS#11 library of CADP for C, which must be installed
and registered with CipherTrust Manager.


Configuration
-------------------------------------------------------------------------------

```csharp
var provider = new ThalesCadpCryptoProvider( new ThalesCadpCryptoProviderOptions()
{
    Username = "signer",
    Password = "...",
} );
```

| Option           | Default                                    |
|------------------|--------------------------------------------|
| `LibraryPath`    | `C:\Program Files\CipherTrust\CADP_for_C\libcadp_pkcs11.dll` (Windows), `/opt/CipherTrust/CADP_for_C/libcadp_pkcs11.so` (Linux) |
| `PropertiesFile` | Found by the library: `NAE_Properties_Conf_Filename`, the installation folder, or the library's folder |
| `SlotId`         | `0`                                        |
| `Username`       | Required: CipherTrust Manager user         |
| `Password`       | Required                                   |
| `Domain`         | The user's domain                          |
| `ConnectorPin`   | None: only for LegacyVAE compatibility mode |

The login is sent to CADP as `[ConnectorPin:][Domain||]Username:Password`.

`PropertiesFile` is passed by setting the `NAE_Properties_Conf_Filename`
environment variable for the whole process. The library reads it when loaded,
so all CADP providers alive in a process share one configuration.


Behaviour
-------------------------------------------------------------------------------

* **Key ids** are the key's name on CipherTrust Manager (`CKA_LABEL`): the
  `KeyName` given on creation, at most 256 characters. Creating a key whose
  name is already in use fails.
* **RSA only**: 2048, 3072 and 4096-bit keys, signing with PKCS#1 v1.5 and any
  hash. EC keys are rejected with `NotSupportedException`: CADP's PKCS#11 API
  reference documents no EC mechanisms.
* **No import**: `ImportKeyPairAsync` throws `NotSupportedException`.
* **Removing** a key deletes it from CipherTrust Manager.
* **Sessions** are read/write, as CADP has no read-only sessions. They are kept open
  and reused: see `MaxSessions` and `SessionIdleTimeout`. Providers in the same
  process cannot be logged in to a slot as different users at the same time.


Tests
-------------------------------------------------------------------------------

`tests/Andalus.Cryptography.ThalesCadp.Tests` runs against CipherTrust Manager,
through CADP for C installed on the machine, when these are set; otherwise
those tests are skipped.

| Variable          | Required | Option           |
|-------------------|----------|------------------|
| `CADP_USERNAME`   | Yes      | `Username`       |
| `CADP_PASSWORD`   | Yes      | `Password`       |
| `CADP_DOMAIN`     |          | `Domain`         |
| `CADP_SLOT`       |          | `SlotId`         |
| `CADP_LIBRARY`    |          | `LibraryPath`    |
| `CADP_PROPERTIES` |          | `PropertiesFile` |

Use a dedicated user or domain: the tests create and delete keys named
`andalus-test-*`.


References
-------------------------------------------------------------------------------

* https://docs-cybersec.thalesgroup.com/bundle/latest-cdsp-cadp-c/page/admin/cadp-advance/pkcs11interoplib-for-netcore/index.html
* https://github.com/ThalesGroup/CipherTrust_Application_Protection/tree/CADP_For_C_8.15/pkcs11/csharp
* https://thalesdocs.com/ctp/con/cadp/cadp-c/8.15.0/extern/CADP_for_C_PKCS11_APIGuide.pdf
