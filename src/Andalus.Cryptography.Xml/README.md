`Andalus.Cryptography.Xml`
===============================================================================

[![NuGet](https://img.shields.io/nuget/v/Andalus.Cryptography.Xml.svg?label=NuGet&logo=nuget)](https://www.nuget.org/packages/Andalus.Cryptography.Xml/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](https://opensource.org/licenses/MIT)


Install
-------------------------------------------------------------------------------

```bash
dotnet add package Andalus.Cryptography.Xml
```


Threads
-------------------------------------------------------------------------------

`XmlDigSig` can sign and verify from several threads at once.

* The same `XmlDigSigOptions`, certificate and `XPathExclusion` list can be used
  for all signatures, as long as nothing changes them meanwhile. Transforms of
  other libraries in `ReferenceTransforms` are the exception: give each signature
  its own.
* Each signature needs its own `XmlDocument`: signing changes the document which
  it is given. Verifying does not, so several threads can verify the same one.


Verifying
-------------------------------------------------------------------------------

| Signature  | Method             | Valid when                                          |
|------------|--------------------|-----------------------------------------------------|
| Enveloped  | `Verify`, `VerifyAll` | every `ds:Signature` is valid and signs the whole document (`URI=""`) |
| Enveloping | `VerifyEnveloping` | the root `ds:Signature` is valid and signs one of its own `ds:Object` elements |
| Detached   | `VerifyDetached`   | the signature is valid and signs the whole document (`URI=""`) |

* **Pass a trusted certificate.** Without one, each signature is checked
  against the key or certificate in its own `ds:KeyInfo`, which whoever signed
  chose: a valid result then proves the document was not changed, not who
  signed it. `VerifySignatureResult.Certificate` says which certificate verified
  the signature, to check against a trusted one.
* **Enveloped content**: read it from `VerifySignatureResult.SignedDocument`,
  not from the document you verified. Anyone can add elements inside a
  `ds:Signature` (in `ds:Object` or `ds:KeyInfo`) and it stays valid, so a query
  such as `//total` could find content which nobody signed. `VerifyAll` only
  returns whether the signatures are valid: use `Verify` to read the content.
* **Detached content**: read it from `VerifySignatureResult.SignedDocument` too.
  The document you verified can have content which the signature leaves out.
* **Allowed XPath transforms**: an XPath transform leaves content out of the
  signature, which anyone can then change. A signature with one is valid only if
  it is in the `allowedXPaths` which you pass; otherwise,
  `VerifySignatureResult.Error` says which one it has. Prefixes do not matter,
  only their namespaces. For UBL, use `UblExtensionPlacement.GetXPathExclusions`.

  ```csharp
  var result = XmlDigSig.Verify( document, certificate, allowedXPaths: [
      XPathExclusion.From( "not( ancestor-or-self::ds:Signature )", ("ds", XmlNs.DigSig) ),
  ] );
  ```
* **Text in XPath transforms**: all text is signed, including text after a comment or
  next to a CDATA section. .NET's `SignedXml` leaves that text out, so anyone can
  add it to a document without breaking the signature. Signatures which it made
  over a document that already had such text are not valid here.
* **Enveloping content**: read it from `VerifySignatureResult.SignedObject`
  only, not from the document you verified. Other elements of it, including
  other `ds:Object` elements, are not signed. `SignedObject` is a copy of what
  was signed, in a document of its own.
* **DTDs are not allowed**: a document with a `<!DOCTYPE>` is not valid. It could
  give elements default attributes which nobody signed.
* **XAdES**: the signed `xades:SigningCertificate` (TS 101 903) or
  `xades:SigningCertificateV2` (EN 319 132-1) must identify the certificate
  which verified the signature, by its digest; when they do not,
  `VerifySignatureResult.Error` says why. `SigningTime` and other properties
  are not checked.
