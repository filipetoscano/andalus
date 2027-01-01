`Andalus.Cryptography.Pkcs11`
===============================================================================

[![NuGet](https://img.shields.io/nuget/v/Andalus.Cryptography.Pkcs11.svg?label=NuGet&logo=nuget)](https://www.nuget.org/packages/Andalus.Cryptography.Pkcs11/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](https://opensource.org/licenses/MIT)


Install
-------------------------------------------------------------------------------

```bash
dotnet add package Andalus.Cryptography.Pkcs11
```


Behaviour
-------------------------------------------------------------------------------

* **Key ids** are the key's `CKA_ID`, hex-encoded. Keys created outside this
  library can be used if both halves share a `CKA_ID`; an id that matches more
  than one key is rejected as ambiguous.
* **Key ids by label**: with `KeyIdentifier = Pkcs11KeyIdentifier.Label`, the
  key id is the key's `CKA_LABEL`, which is the `KeyName` given on creation. No
  `CKA_ID` is set, and creating a key whose name is already taken fails. This is
  for tokens which cannot search by `CKA_ID`.
* **Sessions**: operations which only read from the token use read-only sessions,
  unless `ReadWriteSessions` is set, for tokens which have none.
* **Threads**: one provider can be used from several threads, and several
  providers can use the same token. Each operation has a session to itself.
* **Session reuse**: sessions stay open and logged in between operations, up to
  `MaxSessions` (16) for each provider; when all are in use, operations wait for
  one. Those not used for `SessionIdleTimeout` (5 minutes) are closed. If the
  token closed a session, or logged it out, the operation is done again in a new
  one. Set `MaxSessions` to no more than what the token allows, or to zero to open
  a session for each operation.
* **Login**: PKCS#11 keeps the login state per process, not per session. While
  any session of the process is logged in to a token, the token does not check
  any other PIN. A provider whose PIN is not the one which another provider logged
  in with fails with `CKR_PIN_INCORRECT`; but if *other code* in the process
  logged in, a wrong PIN is not noticed. After changing the PIN of a token,
  dispose the providers which use the old one.
* **Lifetime**: the native library is loaded once per process and finalized
  (`C_Finalize`) when the last provider using it is disposed, and its running
  operations have ended.
