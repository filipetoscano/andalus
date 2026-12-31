namespace Andalus.Cli;

/// <summary />
internal enum CryptoProvider
{
    /// <summary>
    /// File
    /// </summary>
    File,

    /// <summary>
    /// Bouncy Hsm
    /// </summary>
    Bouncy,

    /// <summary>
    /// Azure Key Vault
    /// </summary>
    KeyVault,

    /// <summary>
    /// AWS KMS
    /// </summary>
    AwsKms,

    /// <summary>
    /// Google Cloud Platform KMS
    /// </summary>
    GcpKms,
}
