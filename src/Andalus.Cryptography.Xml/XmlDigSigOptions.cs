using System.Security.Cryptography.X509Certificates;
using System.Security.Cryptography.Xml;

namespace Andalus.Cryptography.Xml;

/// <summary />
public class XmlDigSigOptions
{
    /// <summary />
    public SignatureProfile Profile { get; set; } = SignatureProfile.XmlDigSig;

    /// <summary />
    public string? PropertiesId { get; set; }

    /// <summary />
    public XmlCanonicalization Canonicalization { get; set; } = XmlCanonicalization.XmlDsigExcC14NTransform;

    /// <summary />
    public XmlCanonicalization? XadesCanonicalization { get; set; }

    /// <summary />
    public X509Certificate2? Certificate { get; set; }

    /// <summary />
    public KeyInfoPart AddKeyInfo { get; set; }

    /// <summary />
    public IEnvelopedSignaturePlacement? EnvelopedSignaturePlacement { get; set; }

    /// <summary>
    /// Additional transforms to apply to the document reference.
    /// </summary>
    /// <remarks>
    /// Transforms will be added after the signature transformation and
    /// before document canonicalization. Each signature uses a copy of them, so
    /// that several threads can share the same options; but for transforms of other
    /// libraries, which cannot be copied, and so must not be shared.
    /// </remarks>
    public List<Transform>? ReferenceTransforms { get; set; }
}
