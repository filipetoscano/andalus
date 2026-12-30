namespace Andalus.Cryptography.Pkcs11;

/// <summary>
/// Token attribute which identifies a key pair: what
/// <see cref="KeyReference.KeyId" /> holds.
/// </summary>
public enum Pkcs11KeyIdentifier
{
    /// <summary>
    /// The key id is the key's <c>CKA_ID</c>, hex-encoded. On creation the
    /// provider sets a random <c>CKA_ID</c> on both halves of the key pair.
    /// </summary>
    CkaId,

    /// <summary>
    /// The key id is the key's <c>CKA_LABEL</c>: the <see cref="KeyCreationOptions.KeyName" />
    /// given on creation. Creating a key whose name is already in use fails,
    /// so that the key id stays unambiguous.
    /// </summary>
    /// <remarks>
    /// For tokens which cannot search or set <c>CKA_ID</c>, such as Thales CADP,
    /// where the label is the key's name on the key manager.
    /// </remarks>
    Label,
}
