namespace Andalus.Cryptography.Xml;

/// <summary>
/// Result of verifying with <see cref="StreamingXmlDigSig" />.
/// </summary>
public class StreamingVerifyResult
{
    /// <summary />
    public required bool HasSignatures { get; init; }

    /// <summary>
    /// Whether there are signatures, and all are valid.
    /// </summary>
    public required bool IsValid { get; init; }

    /// <summary />
    public required List<StreamingVerifySignatureResult> Signatures { get; init; }

    /// <summary>
    /// Why no signature was checked, such as when they are too large. <c>null</c>
    /// otherwise: see <see cref="StreamingVerifySignatureResult.Error" />.
    /// </summary>
    public string? Error { get; init; }
}


/// <summary />
public class StreamingVerifySignatureResult
{
    /// <summary />
    public required string? Id { get; init; }

    /// <summary />
    public required bool IsValid { get; init; }

    /// <summary>
    /// Why the signature is not valid, beyond a signature value or digest which does
    /// not match: a malformed signature, one which can only be verified with
    /// <see cref="XmlDigSig" />, or XAdES properties which do not match it.
    /// </summary>
    public string? Error { get; init; }
}
