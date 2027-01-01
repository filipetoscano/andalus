namespace Andalus.Cryptography.Pkcs11;

/// <summary>
/// Sessions which are kept open between operations, each used by one operation
/// at a time.
/// </summary>
/// <remarks>
/// Also counts the operations which are running, so that the library is released
/// only once the last one ends, when disposed meanwhile.
/// </remarks>
/// <typeparam name="T">Session: closed by disposing it.</typeparam>
internal sealed class SessionPool<T> : IDisposable
    where T : class, IDisposable
{
    private readonly Func<T> _open;
    private readonly Func<Exception, bool> _isLost;
    private readonly Action _released;
    private readonly SemaphoreSlim? _slots;
    private readonly TimeSpan _idleTimeout;
    private readonly TimeProvider _time;

    private readonly object _lock = new();

    /// <summary>
    /// Sessions not in use, the last one used at the end. Guarded by <see cref="_lock" />,
    /// as are the fields below.
    /// </summary>
    private readonly List<(T Session, long Since)> _idle = new();
    private ITimer? _timer;
    private bool _timerIsSet;
    private int _running;
    private bool _disposed;


    /// <summary />
    /// <param name="open">Opens a session, ready to be used.</param>
    /// <param name="isLost">
    /// Whether an operation failed since its session no longer works: it is then
    /// done again, with a new one.
    /// </param>
    /// <param name="released">Called once disposed, and no operation is running.</param>
    /// <param name="maxSessions">
    /// Most sessions in use at a time: zero for no limit, and to keep none open.
    /// </param>
    /// <param name="idleTimeout">How long a session is kept open without being used.</param>
    /// <param name="time">Clock: the system's, when <c>null</c>.</param>
    public SessionPool( Func<T> open, Func<Exception, bool> isLost, Action released, int maxSessions, TimeSpan idleTimeout, TimeProvider? time = null )
    {
        _open = open;
        _isLost = isLost;
        _released = released;
        _slots = maxSessions > 0 ? new SemaphoreSlim( maxSessions, maxSessions ) : null;
        _idleTimeout = idleTimeout;
        _time = time ?? TimeProvider.System;
    }


    /// <summary>
    /// Sessions open, and not in use.
    /// </summary>
    public int IdleCount
    {
        get
        {
            lock ( _lock )
                return _idle.Count;
        }
    }


    /// <summary>
    /// Runs an operation in a session of the pool, waiting for one if all are in
    /// use. It can run twice, if its session no longer works.
    /// </summary>
    public async Task<TResult> RunAsync<TResult>( Func<T, TResult> operation, CancellationToken cancellationToken )
    {
        cancellationToken.ThrowIfCancellationRequested();

        lock ( _lock )
            ThrowIfDisposed();

        if ( _slots != null )
            await _slots.WaitAsync( cancellationToken ).ConfigureAwait( false );

        try
        {
            Enter();

            try
            {
                return Run( operation );
            }
            finally
            {
                Exit();
            }
        }
        finally
        {
            _slots?.Release();
        }
    }


    /// <summary>
    /// Runs an operation in a session of its own, which is closed when it ends.
    /// </summary>
    public TResult RunInNew<TResult>( Func<T> open, Func<T, TResult> operation )
    {
        Enter();

        try
        {
            var session = open();

            try
            {
                return operation( session );
            }
            finally
            {
                Close( session );
            }
        }
        finally
        {
            Exit();
        }
    }


    /// <summary>
    /// Closes idle sessions, and the others as their operations end.
    /// </summary>
    public void Dispose()
    {
        List<T> idle;

        lock ( _lock )
        {
            if ( _disposed == true )
                return;

            _disposed = true;
            _running++;
            _timer?.Dispose();
            idle = TakeIdle( _idle.Count );
        }

        idle.ForEach( Close );
        Exit();
    }


    /// <summary>
    /// Closes a session, ignoring any error: one which no longer works cannot be
    /// closed, and that would hide why.
    /// </summary>
    public static void Close( T session )
    {
        try
        {
            session.Dispose();
        }
        catch ( Exception )
        {
            // Nothing else can be done with it
        }
    }


    /// <summary />
    private TResult Run<TResult>( Func<T, TResult> operation )
    {
        var session = TakeLastUsed() ?? _open();

        for ( var isRetry = false; ; isRetry = true )
        {
            TResult result;

            try
            {
                result = operation( session );
            }
            catch ( Exception ex )
            {
                // Whatever the error, the session could be left in the middle of an operation
                Close( session );

                if ( isRetry == true || _isLost( ex ) == false )
                    throw;

                // Others were most likely lost for the same reason
                CloseAllIdle();
                session = _open();
                continue;
            }

            Return( session );
            return result;
        }
    }


    /// <summary />
    private T? TakeLastUsed()
    {
        lock ( _lock )
        {
            if ( _idle.Count == 0 )
                return null;

            var session = _idle[ ^1 ].Session;
            _idle.RemoveAt( _idle.Count - 1 );

            return session;
        }
    }


    /// <summary />
    private void Return( T session )
    {
        lock ( _lock )
        {
            if ( _disposed == false && _slots != null )
            {
                _idle.Add( (session, _time.GetTimestamp()) );
                SetTimer();
                return;
            }
        }

        Close( session );
    }


    /// <summary />
    private void CloseAllIdle()
    {
        List<T> idle;

        lock ( _lock )
            idle = TakeIdle( _idle.Count );

        idle.ForEach( Close );
    }


    /// <summary>
    /// Closes the sessions which were not used for long enough.
    /// </summary>
    private void CloseExpired()
    {
        List<T> expired;

        lock ( _lock )
        {
            _timerIsSet = false;

            if ( _disposed == true )
                return;

            // The library must not be released while closing them
            _running++;
            expired = TakeIdle( _idle.TakeWhile( x => _time.GetElapsedTime( x.Since ) >= _idleTimeout ).Count() );
            SetTimer();
        }

        expired.ForEach( Close );
        Exit();
    }


    /// <summary>
    /// Sets the timer for when the first idle session expires. Not set while there
    /// is none, so that it does not keep alive a provider which is never disposed.
    /// </summary>
    private void SetTimer()
    {
        if ( _timerIsSet == true || _idle.Count == 0 || _idleTimeout == Timeout.InfiniteTimeSpan )
            return;

        var left = _idleTimeout - _time.GetElapsedTime( _idle[ 0 ].Since );
        var due = TimeSpan.FromMilliseconds( Math.Max( 1, Math.Ceiling( left.TotalMilliseconds ) ) );

        _timer ??= _time.CreateTimer( _ => CloseExpired(), null, Timeout.InfiniteTimeSpan, Timeout.InfiniteTimeSpan );
        _timer.Change( due, Timeout.InfiniteTimeSpan );
        _timerIsSet = true;
    }


    /// <summary>
    /// Takes the first <paramref name="count" /> idle sessions.
    /// </summary>
    private List<T> TakeIdle( int count )
    {
        var taken = _idle.Take( count ).Select( x => x.Session ).ToList();
        _idle.RemoveRange( 0, count );

        return taken;
    }


    /// <summary />
    private void Enter()
    {
        lock ( _lock )
        {
            ThrowIfDisposed();
            _running++;
        }
    }


    /// <summary />
    private void Exit()
    {
        bool released;

        // Nothing starts once disposed: this is true only once
        lock ( _lock )
            released = --_running == 0 && _disposed == true;

        if ( released == true )
            _released();
    }


    /// <summary />
    private void ThrowIfDisposed()
    {
        if ( _disposed == true )
            throw new ObjectDisposedException( nameof( Pkcs11CryptoProvider ) );
    }
}
