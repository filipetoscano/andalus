using System.Collections.Concurrent;

namespace Andalus.Cryptography.Pkcs11.Tests;

/// <summary>
/// Session pool, with sessions which are not those of any token.
/// </summary>
public class SessionPoolTest
{
    private static readonly TimeSpan IdleTimeout = TimeSpan.FromMinutes( 5 );

    private readonly ConcurrentBag<FakeSession> _opened = new();
    private readonly ManualTime _time = new();
    private int _released;


    /// <summary />
    [Fact]
    public async Task SessionIsReused()
    {
        var pool = Create();

        for ( var i = 0; i < 5; i++ )
            await pool.RunAsync( x => x.Use(), Ct );

        Assert.False( Assert.Single( _opened ).IsClosed );
        Assert.Equal( 1, pool.IdleCount );
    }


    /// <summary>
    /// Zero sessions is the behaviour without a pool.
    /// </summary>
    [Fact]
    public async Task NothingIsKeptWithoutPool()
    {
        var pool = Create( maxSessions: 0 );

        for ( var i = 0; i < 3; i++ )
            await pool.RunAsync( x => x.Use(), Ct );

        Assert.Equal( 3, _opened.Count );
        Assert.All( _opened, x => Assert.True( x.IsClosed ) );
        Assert.Equal( 0, pool.IdleCount );
    }


    /// <summary>
    /// Each session is used by one operation at a time, and there are no more than
    /// the limit.
    /// </summary>
    [Fact]
    public async Task SessionsAreLimitedAndNotShared()
    {
        var pool = Create( maxSessions: 3 );

        await Task.WhenAll( Enumerable.Range( 0, 200 ).Select( _ => Task.Run( () => pool.RunAsync( x =>
        {
            x.Use();
            Thread.SpinWait( 2000 );
            return x.Leave();
        }, Ct ) ) ) );

        Assert.InRange( _opened.Count, 1, 3 );
        Assert.All( _opened, x => Assert.False( x.WasShared ) );
    }


    /// <summary />
    [Fact]
    public async Task WaitingCanBeCancelled()
    {
        var pool = Create( maxSessions: 1 );
        using var busy = new Blocker();
        var running = Task.Run( () => pool.RunAsync( busy.Run, Ct ), Ct );
        busy.WaitUntilRunning();

        using var cts = new CancellationTokenSource();
        var waiting = pool.RunAsync( x => x.Use(), cts.Token );
        Assert.False( waiting.IsCompleted );

        cts.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>( () => waiting );

        busy.Release();
        await running;

        // The place of the one which was cancelled is not lost
        await pool.RunAsync( x => x.Use(), Ct );
        Assert.Single( _opened );
    }


    /// <summary>
    /// A session could be left in the middle of an operation which fails.
    /// </summary>
    [Fact]
    public async Task SessionIsClosedAfterError()
    {
        var pool = Create();
        var count = 0;

        await Assert.ThrowsAsync<InvalidOperationException>( () => pool.RunAsync<bool>( _ =>
        {
            count++;
            throw new InvalidOperationException();
        }, Ct ) );

        Assert.Equal( 1, count );
        Assert.True( Assert.Single( _opened ).IsClosed );
        Assert.Equal( 0, pool.IdleCount );

        await pool.RunAsync( x => x.Use(), Ct );
        Assert.Equal( 2, _opened.Count );
    }


    /// <summary>
    /// As when an HSM restarts: no session works, nor can be closed.
    /// </summary>
    [Fact]
    public async Task LostSessionsAreReplaced()
    {
        var pool = Create( maxSessions: 2 );
        await OpenTwoAsync( pool );

        foreach ( var session in _opened )
            session.IsLost = true;

        Assert.True( await pool.RunAsync( x => x.Use(), Ct ) );

        // Neither of the two is left
        Assert.Equal( 3, _opened.Count );
        Assert.Equal( 1, pool.IdleCount );
        Assert.Equal( 2, _opened.Count( x => x.IsClosed ) );
    }


    /// <summary />
    [Fact]
    public async Task OperationIsRetriedOnce()
    {
        var pool = Create();
        var count = 0;

        await Assert.ThrowsAsync<LostException>( () => pool.RunAsync<bool>( _ =>
        {
            count++;
            throw new LostException();
        }, Ct ) );

        Assert.Equal( 2, count );
        Assert.All( _opened, x => Assert.True( x.IsClosed ) );

        // The pool still works
        Assert.True( await pool.RunAsync( x => x.Use(), Ct ) );
    }


    /// <summary />
    [Fact]
    public async Task FailureToOpenDoesNotUseUpThePool()
    {
        var fail = true;
        var pool = new SessionPool<FakeSession>( () => fail ? throw new InvalidOperationException() : Open(), _ => false, () => { }, 1, IdleTimeout, _time );

        for ( var i = 0; i < 3; i++ )
            await Assert.ThrowsAsync<InvalidOperationException>( () => pool.RunAsync( x => x.Use(), Ct ) );

        fail = false;
        Assert.True( await pool.RunAsync( x => x.Use(), Ct ) );
    }


    /// <summary />
    [Fact]
    public async Task IdleSessionsAreClosed()
    {
        var pool = Create( maxSessions: 2 );
        await OpenTwoAsync( pool );

        _time.Advance( IdleTimeout - TimeSpan.FromSeconds( 1 ) );
        Assert.Equal( 2, pool.IdleCount );

        // Only one of them is used again
        await pool.RunAsync( x => x.Use(), Ct );
        _time.Advance( TimeSpan.FromSeconds( 1 ) );
        Assert.Equal( 1, pool.IdleCount );
        Assert.Single( _opened, x => x.IsClosed );

        _time.Advance( IdleTimeout );
        Assert.Equal( 0, pool.IdleCount );
        Assert.All( _opened, x => Assert.True( x.IsClosed ) );
        Assert.False( _time.IsTimerSet );

        // Starts over
        await pool.RunAsync( x => x.Use(), Ct );
        Assert.True( _time.IsTimerSet );
        _time.Advance( IdleTimeout );
        Assert.Equal( 0, pool.IdleCount );
    }


    /// <summary />
    [Fact]
    public async Task IdleSessionsCanBeKept()
    {
        var pool = Create( idleTimeout: Timeout.InfiniteTimeSpan );
        await pool.RunAsync( x => x.Use(), Ct );

        _time.Advance( TimeSpan.FromDays( 365 ) );
        Assert.Equal( 1, pool.IdleCount );
    }


    /// <summary>
    /// The library must not be released while an operation uses it.
    /// </summary>
    [Fact]
    public async Task DisposeLetsOperationsEnd()
    {
        var pool = Create( maxSessions: 1 );
        using var busy = new Blocker();
        var running = Task.Run( () => pool.RunAsync( busy.Run, Ct ), Ct );
        busy.WaitUntilRunning();
        var waiting = pool.RunAsync( x => x.Use(), Ct );

        pool.Dispose();
        pool.Dispose();
        Assert.Equal( 0, _released );
        await Assert.ThrowsAsync<ObjectDisposedException>( () => pool.RunAsync( x => x.Use(), Ct ) );
        Assert.Throws<ObjectDisposedException>( () => pool.RunInNew( Open, x => x.Use() ) );

        busy.Release();
        Assert.True( await running );
        await Assert.ThrowsAsync<ObjectDisposedException>( () => waiting );

        Assert.Equal( 1, _released );
        Assert.True( Assert.Single( _opened ).IsClosed );
    }


    /// <summary />
    [Fact]
    public async Task DisposeClosesIdleSessions()
    {
        var pool = Create( maxSessions: 2 );
        await OpenTwoAsync( pool );

        pool.Dispose();

        Assert.All( _opened, x => Assert.True( x.IsClosed ) );
        Assert.Equal( 1, _released );
    }


    /// <summary />
    [Fact]
    public void OwnSessionIsNotKept()
    {
        var pool = Create();

        Assert.True( pool.RunInNew( Open, x => x.Use() ) );
        Assert.Throws<LostException>( () => pool.RunInNew<bool>( Open, _ => throw new LostException() ) );

        Assert.Equal( 2, _opened.Count );
        Assert.All( _opened, x => Assert.True( x.IsClosed ) );
        Assert.Equal( 0, pool.IdleCount );
    }


    /// <summary />
    private static CancellationToken Ct => TestContext.Current.CancellationToken;


    /// <summary />
    private SessionPool<FakeSession> Create( int maxSessions = 4, TimeSpan? idleTimeout = null )
    {
        return new SessionPool<FakeSession>( Open, x => x is LostException, () => Interlocked.Increment( ref _released ), maxSessions, idleTimeout ?? IdleTimeout, _time );
    }


    /// <summary />
    private FakeSession Open()
    {
        var session = new FakeSession();
        _opened.Add( session );

        return session;
    }


    /// <summary />
    private async Task OpenTwoAsync( SessionPool<FakeSession> pool )
    {
        using var busy = new Blocker();
        var running = Task.Run( () => pool.RunAsync( busy.Run, Ct ), Ct );
        busy.WaitUntilRunning();
        await pool.RunAsync( x => x.Use(), Ct );
        busy.Release();
        await running;

        Assert.Equal( 2, _opened.Count );
        Assert.Equal( 2, pool.IdleCount );
    }


    /// <summary />
    private sealed class LostException : Exception;


    /// <summary />
    private sealed class FakeSession : IDisposable
    {
        private int _users;

        /// <summary />
        public bool IsClosed { get; private set; }

        /// <summary />
        public bool IsLost { get; set; }

        /// <summary />
        public bool WasShared { get; private set; }


        /// <summary />
        public bool Use()
        {
            if ( IsLost == true )
                throw new LostException();

            ObjectDisposedException.ThrowIf( IsClosed, this );
            return true;
        }


        /// <summary />
        public bool Leave()
        {
            WasShared |= Interlocked.Increment( ref _users ) != 1;
            Thread.SpinWait( 2000 );
            Interlocked.Decrement( ref _users );

            return true;
        }


        /// <summary />
        public void Dispose()
        {
            IsClosed = true;

            if ( IsLost == true )
                throw new LostException();
        }
    }


    /// <summary>
    /// An operation which runs until told to end.
    /// </summary>
    private sealed class Blocker : IDisposable
    {
        private readonly ManualResetEventSlim _running = new();
        private readonly ManualResetEventSlim _release = new();

        /// <summary />
        public bool Run( FakeSession session )
        {
            _running.Set();
            Assert.True( _release.Wait( TimeSpan.FromSeconds( 20 ) ) );

            return session.Use();
        }

        /// <summary />
        public void WaitUntilRunning() => Assert.True( _running.Wait( TimeSpan.FromSeconds( 20 ) ) );

        /// <summary />
        public void Release() => _release.Set();

        /// <summary />
        public void Dispose() => _release.Set();
    }


    /// <summary>
    /// Clock which only moves when told to, with a single timer.
    /// </summary>
    private sealed class ManualTime : TimeProvider, ITimer
    {
        private long _now;
        private long _due = long.MaxValue;
        private Action _callback = () => { };

        /// <summary />
        public bool IsTimerSet => _due != long.MaxValue;

        /// <summary />
        public override long TimestampFrequency => TimeSpan.TicksPerSecond;

        /// <summary />
        public override long GetTimestamp() => _now;

        /// <summary />
        public override ITimer CreateTimer( TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period )
        {
            _callback = () => callback( state );
            Change( dueTime, period );

            return this;
        }

        /// <summary />
        public bool Change( TimeSpan dueTime, TimeSpan period )
        {
            _due = dueTime == Timeout.InfiniteTimeSpan ? long.MaxValue : _now + dueTime.Ticks;
            return true;
        }

        /// <summary />
        public void Advance( TimeSpan time )
        {
            _now += time.Ticks;

            if ( _now < _due )
                return;

            _due = long.MaxValue;
            _callback();
        }

        /// <summary />
        public void Dispose() => _due = long.MaxValue;

        /// <summary />
        public ValueTask DisposeAsync()
        {
            Dispose();
            return ValueTask.CompletedTask;
        }
    }
}
