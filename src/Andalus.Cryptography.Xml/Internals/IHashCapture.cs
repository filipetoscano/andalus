namespace Andalus.Cryptography.Xml.Internals;

/// <summary>
/// A signing key for <see cref="System.Security.Cryptography.Xml.SignedXml" />
/// which does not sign: it records the hash to sign, so that the provider can
/// sign it asynchronously, outside <c>SignedXml.ComputeSignature</c>.
/// </summary>
/// <remarks>
/// The signature value is not part of <c>ds:SignedInfo</c>, whose hash this
/// is: it can be replaced once the provider has signed.
/// </remarks>
internal interface IHashCapture
{
    /// <summary>
    /// Hash of the canonical <c>ds:SignedInfo</c>, once <c>ComputeSignature</c>
    /// has run.
    /// </summary>
    byte[]? Hash { get; }
}
