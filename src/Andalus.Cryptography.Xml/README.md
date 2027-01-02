`Andalus.Cryptography.Xml`
===============================================================================

[![NuGet](https://img.shields.io/nuget/v/Andalus.Cryptography.Xml.svg?label=NuGet&logo=nuget)](https://www.nuget.org/packages/Andalus.Cryptography.Xml/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](https://opensource.org/licenses/MIT)


Install
-------------------------------------------------------------------------------

```bash
dotnet add package Andalus.Cryptography.Xml
```


Large documents
-------------------------------------------------------------------------------

`XmlDigSig` works on an `XmlDocument`, which takes around 30 to 45 times the size
of the file in memory. `StreamingXmlDigSig` reads and writes streams instead, and
its memory use does not depend on the size of the document.

```csharp
await using var input = File.OpenRead( "invoice.xml" );
await using var output = File.Create( "invoice.signed.xml" );

await StreamingXmlDigSig.SignEnvelopedAsync( input, output, provider, key, HashAlgorithmName.SHA256, new()
{
    Profile = SignatureProfile.XadesEn319_132,
    Certificate = certificate,
    AddKeyInfo = KeyInfoPart.Certificate,
} );
```

```csharp
await using var input = File.OpenRead( "invoice.signed.xml" );
await using var content = File.Create( "invoice.content.xml" );

var result = await StreamingXmlDigSig.VerifyAsync( input, trustedCertificate, signedContent: content );
```

* **Nothing is verified until all of it is**: do not use anything from the
  document, or from `signedContent`, before `IsValid` says so. Discard
  `signedContent` when it is not valid, or an exception is thrown.
* **Read enveloped content from `signedContent`**, not from the document you
  verified: anyone can add elements inside a `ds:Signature`, and it stays valid.
* **Only enveloped and detached signatures**: verifying any others fails, and
  `Error` says that they are not supported.
* **XPath transforms**: only those which leave out elements by name, and optionally
  by the value of a child or descendant, with `=` or `!=`. Sign with them in
  `StreamingXmlDigSigOptions.XPathExclusions`, and allow them with `allowedXPaths`
  when verifying. These include the ones in UBL signatures.

  ```text
  not( ancestor-or-self::p:E )
  not( ancestor-or-self::p:E[ q:Child != 'value' ] )
  not( ancestor-or-self::p:E[ .//q:Descendant != 'value' ] )
  ```
* **Where the signature goes**: `EnvelopedSignaturePlacement`, as in `XmlDigSig`, but
  the placement can only add to the document. It is given an `XmlDocument` with only
  the parts it asks for in `IEnvelopedSignaturePlacement.GetNeeds`. **A placement of
  your own which does not implement it gets the whole document**, in memory.
* **Canonicalization**: any in `XmlCanonicalization`; exclusive by default. When
  verifying, also none, which is the same as Canonical XML 1.0. Exclusive
  canonicalization with a list of inclusive prefixes is not supported.
* **Not always interchangeable with `XmlDigSig`**: `StreamingXmlDigSig` follows the
  standard in what a signature takes from the elements around it, and .NET's
  `SignedXml`, which `XmlDigSig` uses, does not. Each can reject the signatures of
  the other when the document element has attributes such as `xml:lang`; or, for
  detached signatures with inclusive canonicalization, when it declares namespaces.
* **The input must be seekable** for enveloped signatures, since it is read twice,
  or three times to sign with a placement other than the first or last child.
  Detached signatures read it once.
* **A trusted certificate is required** to verify.
* **Carriage returns** written as `&#13;` in text are signed as the standard says.
  `XmlDigSig` signs a line feed in their place, as .NET does, so each fails to verify
  the other's signatures of such documents. Windows line endings are not affected.


Threads
-------------------------------------------------------------------------------

`XmlDigSig` and `StreamingXmlDigSig` can sign and verify from several threads at
once.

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
