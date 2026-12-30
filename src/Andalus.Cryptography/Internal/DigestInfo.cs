using System.Security.Cryptography;

namespace Andalus.Cryptography.Internal;

/// <summary>
/// DER encoding of the PKCS#1 v1.5 <c>DigestInfo</c> structure (RFC 8017, 9.2).
/// </summary>
/// <remarks>
/// Needed by signers which apply PKCS#1 v1.5 padding to raw input, such as
/// PKCS#11 <c>CKM_RSA_PKCS</c>: they do not know which hash was used, so the
/// caller must wrap the hash with its algorithm identifier.
/// </remarks>
internal static class DigestInfo
{
    private static readonly byte[] Sha256Prefix = [ 0x30, 0x31, 0x30, 0x0D, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20 ];
    private static readonly byte[] Sha384Prefix = [ 0x30, 0x41, 0x30, 0x0D, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02, 0x05, 0x00, 0x04, 0x30 ];
    private static readonly byte[] Sha512Prefix = [ 0x30, 0x51, 0x30, 0x0D, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03, 0x05, 0x00, 0x04, 0x40 ];


    /// <summary>
    /// Wraps a hash value in a DER-encoded <c>DigestInfo</c>.
    /// </summary>
    /// <exception cref="NotSupportedException">The hash algorithm is not supported.</exception>
    /// <exception cref="ArgumentException">The hash length does not match the hash algorithm.</exception>
    internal static byte[] Encode( HashAlgorithmName hashAlgorithm, ReadOnlySpan<byte> hash )
    {
        var (prefix, length) = hashAlgorithm.Name switch
        {
            "SHA256" => (Sha256Prefix, 32),
            "SHA384" => (Sha384Prefix, 48),
            "SHA512" => (Sha512Prefix, 64),
            _ => throw new NotSupportedException( $"Hash algorithm '{hashAlgorithm.Name}' is not supported." ),
        };

        if ( hash.Length != length )
            throw new ArgumentException( $"Expected a {length}-byte {hashAlgorithm.Name} hash, got {hash.Length} bytes.", nameof( hash ) );

        return [ .. prefix, .. hash ];
    }
}
