using System.Net;
using Xunit;

namespace Payjoin.Tests;

/// <summary>
/// What a wallet writes to send its session requests through OHTTP relays:
/// one HTTP POST over its own <see cref="HttpClient"/>, with the timeout and
/// size limit the library gives it.
/// </summary>
public sealed class HttpClientRelayHttp : RelayHttp
{
    // HttpClient sends no User-Agent unless asked to, and follows redirects
    // unless told not to.
    private static readonly HttpClient Http = new(new SocketsHttpHandler { UseProxy = false, AllowAutoRedirect = false });

    public readonly List<string> Calls = new();

    public Task<byte[]> Post(string url, string contentType, byte[] body, ulong timeoutMs, ulong maxBytes)
    {
        var post = PostInner(url, contentType, body, timeoutMs, maxBytes);
        // When the library drops an attempt (RelayCancel), the generated code
        // stops waiting on this task but it runs on. Observe its fault so it
        // does not surface later as an unobserved task exception.
        post.ContinueWith(t => _ = t.Exception, TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously);
        return post;
    }

    private async Task<byte[]> PostInner(string url, string contentType, byte[] body, ulong timeoutMs, ulong maxBytes)
    {
        lock (Calls) Calls.Add(url);
        using var timeout = new CancellationTokenSource(TimeSpan.FromMilliseconds(timeoutMs));
        try
        {
            var content = new ByteArrayContent(body);
            content.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue(contentType);
            using var request = new HttpRequestMessage(HttpMethod.Post, url) { Content = content };
            request.Headers.Accept.ParseAdd("*/*");
            using var response = await Http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, timeout.Token);
            if (!response.IsSuccessStatusCode) throw new RelayHttpException.Status((ushort)response.StatusCode);
            await using var stream = await response.Content.ReadAsStreamAsync(timeout.Token);
            var data = new MemoryStream();
            var buffer = new byte[4096];
            int read;
            while ((read = await stream.ReadAsync(buffer, timeout.Token)) > 0)
            {
                if ((ulong)(data.Length + read) > maxBytes) throw new RelayHttpException.Oversize();
                data.Write(buffer, 0, read);
            }
            return data.ToArray();
        }
        catch (OperationCanceledException) when (timeout.IsCancellationRequested)
        {
            throw new RelayHttpException.Timeout();
        }
        catch (HttpRequestException e)
        {
            throw new RelayHttpException.Transport(e.Message);
        }
    }
}

/// <summary>Answers each relay as scripted and records every call.</summary>
public sealed class ScriptedRelayHttp : RelayHttp
{
    private readonly Dictionary<string, Func<Task<byte[]>>> _answers;
    public readonly List<(string Relay, string ContentType, ulong TimeoutMs, ulong MaxBytes)> Calls = new();

    public ScriptedRelayHttp(Dictionary<string, Func<Task<byte[]>>> answers) { _answers = answers; }

    public Task<byte[]> Post(string url, string contentType, byte[] body, ulong timeoutMs, ulong maxBytes)
    {
        var relay = _answers.Keys.First(url.StartsWith);
        lock (Calls) Calls.Add((relay, contentType, timeoutMs, maxBytes));
        return _answers[relay]();
    }
}

public class RelayLoopTests : IAsyncLifetime
{
    private const string Address = "tb1q6d3a2w975yny0asuvd9a67ner4nks58ff0q8g4";
    private const ulong RelayTimeoutMs = 60_000;
    private const ulong MaxResponseBytes = 8_320;
    private static readonly byte[] OhttpKeysData = Convert.FromHexString(
        "01001604ba48c49c3d4a92a3ad00ecc63a024da10ced02180c73ec12d8a7ad2cc91bb483824fe2bee8d28bfe2eb2fc6453bc4d31cd851e8a6540e86c5382af588d370957000400010003");
    private readonly List<string> _unobserved = new();
    private TestServices? _services;

    public ValueTask InitializeAsync()
    {
        TaskScheduler.UnobservedTaskException += (_, e) => { lock (_unobserved) _unobserved.Add(e.Exception.ToString()); };
        return ValueTask.CompletedTask;
    }

    public ValueTask DisposeAsync()
    {
        _services?.Dispose();
        GC.Collect();
        GC.WaitForPendingFinalizers();
        Assert.Empty(_unobserved);
        return ValueTask.CompletedTask;
    }

    private static Initialized Receiver(string directory, OhttpKeys? keys = null) =>
        new ReceiverBuilder(Address, directory, keys ?? OhttpKeys.Decode(OhttpKeysData))
            .Build()
            .Save(new InMemoryReceiverPersister());

    private static Task<byte[]> Fail(RelayHttpException e) => Task.FromException<byte[]>(e);

    [Fact]
    public async Task EveryRelayFaultFailsOverWithTheLibraryLimits()
    {
        var http = new ScriptedRelayHttp(new()
        {
            ["https://a.example.org"] = () => Fail(new RelayHttpException.Timeout()),
            ["https://b.example.org"] = () => Fail(new RelayHttpException.Status(502)),
            // An adapter that ignores maxBytes.
            ["https://c.example.org"] = () => Task.FromResult(new byte[MaxResponseBytes + 1]),
            ["https://d.example.org"] = () => Task.FromResult(new byte[8192]),
        });
        var relays = new[] { "https://a.example.org", "https://b.example.org", "https://c.example.org", "https://d.example.org" };
        var session = Receiver("https://example.com");

        var failed = await Assert.ThrowsAsync<RelayException.AllFailed>(() => session.PollViaRelays(relays, http));

        var kinds = failed.@failures.ToDictionary(f => f.Relay, f => f.Kind);
        Assert.Equal(RelayFaultKind.Timeout, kinds["https://a.example.org/"]);
        Assert.Equal(RelayFaultKind.Status, kinds["https://b.example.org/"]);
        Assert.Equal(RelayFaultKind.Oversize, kinds["https://c.example.org/"]);
        Assert.Equal(RelayFaultKind.Undecapsulated, kinds["https://d.example.org/"]);
        Assert.All(http.Calls, call =>
        {
            Assert.Equal("message/ohttp-req", call.ContentType);
            Assert.Equal(RelayTimeoutMs, call.TimeoutMs);
            Assert.Equal(MaxResponseBytes, call.MaxBytes);
        });
        // The order is the session's, whatever order the wallet passes.
        var order = http.Calls.Select(c => c.Relay).ToList();
        http.Calls.Clear();
        await Assert.ThrowsAsync<RelayException.AllFailed>(() => session.PollViaRelays(relays.Reverse().ToArray(), http));
        Assert.Equal(order, http.Calls.Select(c => c.Relay));
    }

    [Fact]
    public async Task NoRequestThroughTheDirectoryOperator()
    {
        var http = new ScriptedRelayHttp(new() { ["https://relay.example.com"] = () => Task.FromResult(new byte[8192]) });
        await Assert.ThrowsAsync<RelayException.NoRelay>(
            () => Receiver("https://example.com").PollViaRelays(new[] { "https://relay.example.com" }, http));
        Assert.Empty(http.Calls);
    }

    /// <summary>
    /// C# cannot cancel a call into Rust, only stop waiting for it. A
    /// RelayCancel stops the loop and drops the request in flight, and the
    /// adapter's own task, which runs on to its timeout, leaves no unobserved
    /// fault behind.
    /// </summary>
    [Fact]
    public async Task RelayCancelStopsTheRequestInFlight()
    {
        var listener = new System.Net.Sockets.TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var hold = $"http://127.0.0.1:{((IPEndPoint)listener.LocalEndpoint).Port}";
        using var accepted = listener.AcceptTcpClientAsync();
        var http = new HttpClientRelayHttp();
        var cancel = new RelayCancel();

        var call = Receiver("https://example.com").PollViaRelays(new[] { hold }, http, cancel);
        await accepted.WaitAsync(TimeSpan.FromSeconds(5));
        var stopwatch = System.Diagnostics.Stopwatch.StartNew();
        cancel.Cancel();

        await Assert.ThrowsAsync<RelayException.Cancelled>(() => call);
        Assert.True(stopwatch.Elapsed < TimeSpan.FromSeconds(1), $"took {stopwatch.Elapsed}");
        Assert.Single(http.Calls);
        listener.Stop();
    }

    /// <summary>
    /// A session fails over from a relay that is down to the test relay, and
    /// stops at the first relay that delivers the directory's answer.
    /// </summary>
    [Fact]
    public async Task PollFailsOverToTheDirectoryAnswer()
    {
        _services = TestServices.Initialize();
        _services.WaitForServicesReady();
        var directory = _services.DirectoryUrl();
        var live = _services.OhttpRelayUrl();
        var keys = _services.FetchOhttpKeys();
        // Nothing listens on the discard port, so this relay always fails.
        var dead = "http://127.0.0.1:9";
        static string Host(string url) => new System.Uri(url).Authority;

        // Each session has its own order. Half of them try the dead relay
        // first and must fail over.
        for (var i = 0; i < 64; i++)
        {
            var http = new HttpClientRelayHttp();
            var transition = await Receiver(directory, keys).PollViaRelays(new[] { dead, live, directory }, http);
            Assert.IsType<InitializedTransitionOutcome.Stasis>(transition.Save(new InMemoryReceiverPersister()));
            var tried = http.Calls.Select(Host).ToList();
            if (tried[0] == Host(dead))
            {
                Assert.Equal(new[] { Host(dead), Host(live) }, tried);
                return;
            }
            Assert.Equal(new[] { Host(live) }, tried);
        }
        Assert.Fail("no session tried the dead relay first");
    }
}
