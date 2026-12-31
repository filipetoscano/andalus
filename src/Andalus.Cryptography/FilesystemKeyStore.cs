using System.Text.Json;
using System.Text.Json.Serialization;

namespace Andalus.Cryptography;

/// <summary />
public class FilesystemKeyStore : IKeyStore
{
    private readonly string _root;


    /// <summary />
    public FilesystemKeyStore( FilesystemKeyStoreOptions options )
    {
        _root = Path.GetFullPath( Path.Combine( Environment.CurrentDirectory, options.RootDirectory ) );
        Directory.CreateDirectory( _root );
    }


    /// <inheritdoc />
    public async Task CreateAsync( KeypairRecord record, CancellationToken cancellationToken )
    {
        var dirpath = KeyDirectory( record.KeyId );
        Directory.CreateDirectory( dirpath );

        var fmet = Path.Combine( dirpath, "metadata.json" );
        var fkey = Path.Combine( dirpath, "private.txt" );
        var fpub = Path.Combine( dirpath, "public.txt" );

        await File.WriteAllTextAsync( fkey, record.PrivateKeyPem, cancellationToken ).ConfigureAwait( false );
        await File.WriteAllTextAsync( fpub, record.PublicKeyPem, cancellationToken ).ConfigureAwait( false );


        /*
         * 
         */
        var meta = new KeypairMetadata()
        {
            KeyType = record.KeyType,
            KeyName = record.Name,
            MomentCreated = record.MomentCreated,
            MomentExpiry = record.MomentExpiry,
            Tags = record.Tags,
        };

        var json = JsonSerializer.Serialize( meta, _jso );
        await File.WriteAllTextAsync( fmet, json, cancellationToken ).ConfigureAwait( false );
    }


    /// <inheritdoc />
    public Task<RemoveResult> RemoveAsync( string keyId, CancellationToken cancellationToken )
    {
        var dirpath = KeyDirectory( keyId );
        Directory.Delete( dirpath, true );

        return Task.FromResult( new RemoveResult() );
    }


    /// <inheritdoc />
    public async Task<KeypairRecord> RetrieveAsync( string keyId, CancellationToken cancellationToken )
    {
        var dirpath = KeyDirectory( keyId );
        var fmet = Path.Combine( dirpath, "metadata.json" );
        var fkey = Path.Combine( dirpath, "private.txt" );
        var fpub = Path.Combine( dirpath, "public.txt" );

        var json = await File.ReadAllTextAsync( fmet, cancellationToken ).ConfigureAwait( false );
        var meta = JsonSerializer.Deserialize<KeypairMetadata>( json, _jso )!;

        var privateKey = await File.ReadAllTextAsync( fkey, cancellationToken ).ConfigureAwait( false );
        var publicKey = await File.ReadAllTextAsync( fpub, cancellationToken ).ConfigureAwait( false );

        return new KeypairRecord()
        {
            KeyId = keyId,
            KeyType = meta.KeyType,
            Name = meta.KeyName,
            MomentCreated = meta.MomentCreated,
            MomentExpiry = meta.MomentExpiry,
            PrivateKeyPem = privateKey,
            PublicKeyPem = publicKey,
            Tags = meta.Tags,
        };
    }


    /// <summary>
    /// Characters which a key id may not contain, on any OS: the characters
    /// Windows does not allow in a file name, which include both directory
    /// separators and the volume separator.
    /// </summary>
    /// <remarks>
    /// <see cref="Path.GetInvalidFileNameChars" /> is not enough: on Linux and
    /// macOS it returns only <c>/</c> and NUL, so a key id such as <c>..\x</c>
    /// would be accepted there, and escape the key store once on Windows.
    /// </remarks>
    private static readonly char[] _invalidKeyIdChars = [
        .. Path.GetInvalidFileNameChars(),
        .. "<>:\"/\\|?*",
        .. Enumerable.Range( 0, 32 ).Select( c => (char) c ),
    ];


    /// <summary>
    /// Resolves the directory for a key, rejecting any key id which is not a
    /// single path segment: otherwise a key id such as <c>..</c> or an absolute
    /// path would read, write or delete outside of the key store.
    /// </summary>
    private string KeyDirectory( string keyId )
    {
        if ( string.IsNullOrWhiteSpace( keyId ) == true
            || keyId == "." || keyId == ".."
            || keyId.IndexOfAny( _invalidKeyIdChars ) >= 0 )
            throw new ArgumentException( "Key id is not a valid key store identifier.", nameof( keyId ) );

        var dirpath = Path.GetFullPath( Path.Combine( _root, keyId ) );

        if ( string.Equals( Path.GetDirectoryName( dirpath ), _root.TrimEnd( Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar ), StringComparison.OrdinalIgnoreCase ) == false )
            throw new ArgumentException( "Key id resolves outside of the key store.", nameof( keyId ) );

        return dirpath;
    }


    /// <summary />
    private static readonly JsonSerializerOptions _jso = new()
    {
        WriteIndented = true,
        Converters = { new JsonStringEnumConverter() },
    };


    /// <summary />
    internal sealed class KeypairMetadata
    {
        /// <summary />
        public required string KeyName { get; init; }

        /// <summary />
        public required KeyType KeyType { get; init; }

        /// <summary />
        public required DateTimeOffset MomentCreated { get; init; }

        /// <summary />
        public DateTimeOffset? MomentExpiry { get; init; }

        /// <summary />
        public required Dictionary<string, string> Tags { get; init; }
    }
}
