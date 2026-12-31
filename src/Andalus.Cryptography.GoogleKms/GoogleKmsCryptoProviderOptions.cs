using Google.Cloud.Kms.V1;

namespace Andalus.Cryptography.GoogleKms;

/// <summary />
public sealed class GoogleKmsCryptoProviderOptions
{
    /// <summary>
    /// GCP project ID.
    /// </summary>
    public required string ProjectId { get; init; }

    /// <summary>
    /// GCP location (e.g. "europe-west1", "global").
    /// </summary>
    public required string LocationId { get; init; }

    /// <summary>
    /// Key ring name within the project/location.
    /// </summary>
    public required string KeyRingId { get; init; }

    /// <summary>
    /// Optional pre-configured KMS client. If null, a default client
    /// is created using Application Default Credentials (ADC).
    /// </summary>
    public KeyManagementServiceClient? KmsClient { get; init; }

    /// <summary>
    /// Id of the import job which <see cref="GoogleKmsCryptoProvider.ImportKeyPairAsync" />
    /// wraps keys for, in the provider's key ring. When <c>null</c>, import is
    /// not permitted.
    /// </summary>
    /// <remarks>
    /// The job must already exist, with HSM protection: for instance from
    /// <c>gcloud kms import-jobs create</c>. The provider never creates one.
    /// An import job expires three days after its creation, and its id can
    /// never be used again in the key ring.
    /// </remarks>
    public string? ImportJobId { get; init; }
}
