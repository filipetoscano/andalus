`Andalus.Cryptography.BouncyHsm`
===============================================================================

[![NuGet](https://img.shields.io/nuget/v/Andalus.Cryptography.BouncyHsm.svg?label=NuGet&logo=nuget)](https://www.nuget.org/packages/Andalus.Cryptography.BouncyHsm/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](https://opensource.org/licenses/MIT)


Install
-------------------------------------------------------------------------------

```bash
dotnet add package Andalus.Cryptography.BouncyHsm
```


Configuration
-------------------------------------------------------------------------------

A BouncyHsm server listens on two endpoints:

| Endpoint             | Default                   | Used by                                     |
|----------------------|---------------------------|---------------------------------------------|
| REST API and web UI  | `http://localhost:5000/`  | `BouncyHsm.Client`: managing slots and keys |
| PKCS#11 TCP server   | `tcp://127.0.0.1:8765`    | The native PKCS#11 library, so this provider |

`BouncyHsmCryptoProviderOptions.Endpoint` is the **PKCS#11 TCP endpoint**
(the server's `BouncyHsmSetup:TcpEndpoint` setting), as `tcp://host:port`;
an `http://` or `https://` URL is rejected. Leave it `null` to use the native
library's default, or the `BOUNCY_HSM_CFG_STRING` environment variable.

```csharp
var provider = new BouncyHsmCryptoProvider( new BouncyHsmCryptoProviderOptions()
{
    Endpoint = new Uri( "tcp://127.0.0.1:8765" ),
    SlotId = 1,
    UserPin = "123456",
} );
```

The endpoint is passed by setting `Server` and `Port` in `BOUNCY_HSM_CFG_STRING`
for the whole process (other settings in it are kept). The native library reads
it when loaded, so all BouncyHsm providers alive in a process share one endpoint.


Tests
-------------------------------------------------------------------------------

`tests/Andalus.Cryptography.BouncyHsm.Tests` runs against a BouncyHsm server: it
creates a throwaway slot through the REST API and deletes it afterwards. The
tests are skipped when no server answers.

| Variable           | Default                  |
|--------------------|--------------------------|
| `BOUNCYHSM_URL`    | `http://localhost:5000/` |
| `BOUNCYHSM_PKCS11` | `tcp://127.0.0.1:8765`   |
