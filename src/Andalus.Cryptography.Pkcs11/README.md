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
* **Threads**: each operation opens its own session, so one provider can be used
  from several threads, and several providers can use the same token.
* **Login**: PKCS#11 keeps the login state per process, not per session. While
  any session of the process is logged in to a token, a provider treats
  `CKR_USER_ALREADY_LOGGED_IN` as success, *even if its own PIN is wrong*.
* **Lifetime**: the native library is loaded once per process and finalized
  (`C_Finalize`) when the last provider using it is disposed.
