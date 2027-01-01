using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using System.Threading.Channels;

namespace GodelGate;

/// <summary>Scans against the Console; no endpoint agent is required. Transport failures fail open, with
/// two exceptions. A Kill Switch lock the Console reported throws GateAgentContainedException in both
/// modes, turns audit scanning synchronous so a release is seen at once, and stays in force while the
/// Console cannot confirm that release. And General Settings sets a default for when the Console is down
/// plus exceptions (users, teams, tags, agents) that get the opposite: every answered scan carries what
/// applies to its user and this agent (<c>console_outage_action</c>) and to this agent's other users
/// (<c>console_outage_fallback</c>). When that is <c>block</c> and a later waited-for scan cannot reach
/// the Console at all, the scan returns a block instead of failing open.
/// A Console that answered with an error, or a scan still running when the budget ran out, keeps failing
/// open, as does a client that has not yet heard from the Console.</summary>
public sealed class GateClient : IAsyncDisposable
{
    public const string Version = "0.9.0";
    public GateOptions Options { get; }
    private readonly HttpClient _http;
    private readonly Task<Dictionary<string, string>> _workloadIdentity;
    private readonly bool _ownsHttp;
    private readonly SemaphoreSlim _authLock = new(1, 1);
    private readonly Channel<JsonObject> _queue;
    private readonly CancellationTokenSource _shutdown = new();
    private readonly Task _worker;
    private readonly string _session = "dotnet-sdk-" + Guid.NewGuid();
    private string? _accessToken, _refreshToken, _credential;
    private DateTimeOffset _expires;
    private long _retryAfter, _pending;
    private bool _disposed;
    // Sending a file takes longer than sending an event, and a scan that runs out of time pauses all others.
    private static readonly TimeSpan MinDownloadTimeout = TimeSpan.FromSeconds(30);
    // What the Console said to do while it is down: per user (key "" when anonymous), for users not yet
    // scanned, and whether the failure behind the current cooldown was the Console being unreachable.
    private const int MaxOutageSubjects = 10_000;
    private readonly ConcurrentDictionary<string, bool> _outageBlocks = new();
    private volatile bool _outageFallbackBlocks, _cooldownOutage;
    private readonly ConcurrentDictionary<(string? User, string Framework), Decision> _locks = new();

    /// <summary>Whether any user/framework on this client has a known Kill Switch lock.</summary>
    public bool Contained => !_locks.IsEmpty;

    /// <summary>What a scan for <paramref name="user"/> gets while the Console is unreachable (<c>allow</c> or
    /// <c>block</c>), as last learned from an answer.</summary>
    public string ConsoleOutageAction(string? user = null) => OutageBlocks(user?.Trim().ToLowerInvariant()) ? "block" : "allow";

    private bool OutageBlocks(string? user) => _outageBlocks.TryGetValue(user ?? "", out var blocks) ? blocks : _outageFallbackBlocks;

    public GateClient(GateOptions options, HttpClient? httpClient = null)
    {
        if (string.IsNullOrWhiteSpace(options.AgentName) || string.IsNullOrWhiteSpace(options.Team))
            throw new ArgumentException("AgentName and Team are required (or set GGATE_AGENT_NAME and GGATE_TEAM).");
        if (options.Timeout <= TimeSpan.Zero || options.Cooldown < TimeSpan.Zero || options.QueueCapacity < 1)
            throw new ArgumentException("Timeout and QueueCapacity must be positive; Cooldown cannot be negative.");
        if (options.ConsoleUrl is not null && (!Uri.TryCreate(options.ConsoleUrl, UriKind.Absolute, out var uri)
            || uri.Scheme is not ("https" or "http") || !string.IsNullOrEmpty(uri.UserInfo)))
            throw new ArgumentException("ConsoleUrl must be an HTTP(S) URL without credentials.");
        Options = options;
        _workloadIdentity = options.Enabled && options.CloudInstanceMetadata ? GodelGate.WorkloadMetadata.DiscoverAsync(options.WorkloadIdentity) : Task.FromResult(new Dictionary<string, string>());
        _http = httpClient ?? new HttpClient(new HttpClientHandler { AllowAutoRedirect = false });
        // Edge bot filters reject clients without a user agent, and a rejected scan fails open.
        if (_http.DefaultRequestHeaders.UserAgent.Count == 0) _http.DefaultRequestHeaders.TryAddWithoutValidation("User-Agent", $"ggate-dotnet-sdk/{Version}");
        _ownsHttp = httpClient is null;
        _queue = Channel.CreateBounded<JsonObject>(new BoundedChannelOptions(options.QueueCapacity) {
            SingleReader = true, FullMode = BoundedChannelFullMode.Wait });
        _worker = DrainAsync();
    }

    public Task<Decision> ScanPromptAsync(string text, ScanOptions? options = null, CancellationToken cancellationToken = default) =>
        ScanAsync(new JsonObject { ["surface"] = "prompt", ["text"] = text, ["attachments"] = Wire.Node(options?.Attachments) }, text, false, options, cancellationToken);

    public Task<Decision> ScanResponseAsync(string text, ScanOptions? options = null, CancellationToken cancellationToken = default) =>
        ScanAsync(new JsonObject { ["surface"] = "response", ["text"] = text, ["model"] = options?.Model,
            ["attachments"] = Wire.Node(options?.Attachments), ["thinking"] = options?.Thinking,
            ["stop_reason"] = options?.StopReason, ["usage"] = Wire.Node(options?.Usage), ["duration_ms"] = options?.DurationMs }, text, true, options, cancellationToken);

    /// <summary>Scan a tool call before it runs. <paramref name="input"/> is the call's arguments, as an object or its JSON
    /// text: the Console finds the packages a call adds by the names of its arguments.</summary>
    public Task<Decision> ScanToolCallAsync(string tool, object? input, ScanOptions? options = null, CancellationToken cancellationToken = default) =>
        ScanAsync(new JsonObject { ["surface"] = "mcp_tool", ["tool"] = tool,
            ["server"] = options?.Server ?? options?.Framework ?? "generic", ["service"] = options?.Service,
            ["server_info"] = Wire.Node(options?.ServerInfo), ["input_summary"] = Wire.Node(input) },
            Wire.Node(input)?.ToJsonString() ?? tool, false, options, cancellationToken);

    /// <summary>Scan plaintext and metadata before persistence. Always waits, including in audit mode.
    /// Enforcement defaults to true; pass enforce=false and inspect the decision for manual handling.</summary>
    public Task<Decision> ScanMemoryWriteAsync(object? content, ScanOptions? options = null,
        CancellationToken cancellationToken = default, string store = "memory", string operation = "put", bool enforce = true) =>
        ScanToolCallAsync("memory.write", new { store, operation, content },
            (options ?? new ScanOptions { Framework = "memory" }) with { Wait = true, Enforce = enforce }, cancellationToken);

    public Task<Decision> ScanToolResultAsync(string tool, string output, ScanOptions? options = null, CancellationToken cancellationToken = default) =>
        ScanAsync(new JsonObject { ["surface"] = "tool_result", ["tool"] = tool, ["output"] = output,
            ["kind"] = options?.Kind ?? "other", ["server"] = options?.Server, ["service"] = options?.Service,
            ["input"] = CallArguments(options?.ToolInput), ["ok"] = options?.Ok ?? true, ["truncated"] = options?.Truncated ?? false,
            ["output_len"] = options?.OutputLength, ["exit_code"] = options?.ExitCode, ["duration_ms"] = options?.DurationMs }, output, true, options, cancellationToken);

    public Task<Decision> ScanShellAsync(string command, string[]? argv = null, ScanOptions? options = null, CancellationToken cancellationToken = default) =>
        ScanAsync(new JsonObject { ["surface"] = "shell", ["command"] = command, ["argv"] = Wire.Node(argv ?? []) }, command, false, options, cancellationToken);

    public Task<Decision> ScanFileAsync(string path, string action = "read", string? content = null, ScanOptions? options = null, CancellationToken cancellationToken = default)
    {
        if (action is not ("read" or "write" or "edit" or "delete")) throw new ArgumentException("Invalid file action", nameof(action));
        return ScanAsync(new JsonObject { ["surface"] = action == "read" ? "file_read" : "file_write", ["path"] = path,
            ["action"] = action, ["content"] = content }, content ?? path, false, options, cancellationToken);
    }

    /// <summary>Scan a file the agent downloaded from <paramref name="url"/> for malware, before it is opened or run. Sends its
    /// first 16 MiB, whatever CaptureFileText says, and never redacts them. Waits up to 30 seconds, or Timeout if that is
    /// longer. A file that cannot be read is not scanned: a decision that allows it then has FailOpen set.</summary>
    public Task<Decision> ScanDownloadAsync(string path, string url, ScanOptions? options = null, CancellationToken cancellationToken = default) =>
        ScanDownloadAsync(() => Download.FromPathAsync(path, cancellationToken), path, url, options, cancellationToken);

    /// <summary>Scan downloaded content that is not in a file. The stream is read to its end and left open.</summary>
    public Task<Decision> ScanDownloadAsync(Stream content, string filename, string url, ScanOptions? options = null, CancellationToken cancellationToken = default) =>
        ScanDownloadAsync(() => Download.FromStreamAsync(content, filename, cancellationToken), filename, url, options, cancellationToken);

    /// <summary>Scan downloaded content that is in memory.</summary>
    public Task<Decision> ScanDownloadAsync(byte[] content, string filename, string url, ScanOptions? options = null, CancellationToken cancellationToken = default) =>
        ScanDownloadAsync(new MemoryStream(content, writable: false), filename, url, options, cancellationToken);

    private async Task<Decision> ScanDownloadAsync(Func<Task<JsonObject>> read, string path, string url, ScanOptions? options, CancellationToken ct)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(url);
        if (!Options.Enabled) return Decision.Pass();
        JsonObject? file = null;
        try
        {
            file = await read();
            file["downloaded_from"] = Options.Redact ? Redact(url, out _) : url;
        }
        // The event is still sent: the Console's rules for the path and a Kill Switch lock apply without the file.
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            Trace.TraceWarning($"Gödel Gate: downloaded file not scanned for malware: {ex.Message}");
        }
        var decision = await ScanAsync(new JsonObject { ["surface"] = "file_write", ["path"] = path, ["action"] = "write",
            ["content_len"] = file?["size"]!.DeepClone() }, path, false, options, ct, file);
        if (file is null && !decision.Blocked) decision.Raw["fail_open"] = true;
        return decision;
    }

    public Task<Decision> ScanWebAsync(string url, string? method = null, ScanOptions? options = null, CancellationToken cancellationToken = default) =>
        ScanAsync(new JsonObject { ["surface"] = "web", ["url"] = url, ["method"] = method,
            ["domain"] = Uri.TryCreate(url, UriKind.Absolute, out var uri) ? uri.Host : null }, url, false, options, cancellationToken);

    private async Task<Decision> ScanAsync(JsonObject payload, string primaryText, bool post, ScanOptions? options, CancellationToken ct,
        JsonObject? download = null)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ct.ThrowIfCancellationRequested();
        options ??= new ScanOptions();
        if (!Options.Enabled) return Decision.Pass();
        var (capturedAt, seq) = NextStamp();
        var user = options.HasUser ? GateUser.Normalize(options.User) : GateUser.Resolve(Options.User);
        var subject = Subject(user, options.Framework);
        var pre = !post || options.BeforeDelivery || options.Enforce;
        var wait = options.Wait || options.Enforce || options.BeforeDelivery || (!post && Options.Mode == ScanMode.Sync) || _locks.ContainsKey(subject);
        int redactions = 0;
        if (Options.Redact) Redact(payload, ref redactions);
        var labels = Options.Labels.ToDictionary(x => x.Key, x => x.Value);
        labels["language"] = "dotnet"; labels["framework"] = options.Framework;
        var request = new JsonObject {
            ["event"] = new JsonObject {
                ["id"] = Guid.NewGuid().ToString(), ["timestamp"] = capturedAt.ToString("O"),
                ["phase"] = pre ? "pre" : "post",
                ["workload_identity"] = Wire.Node(await _workloadIdentity),
                ["identity"] = Wire.Node(new { org_id = Options.OrgId, user, host = Options.Host,
                    workstation_id = Options.WorkstationId, agent_source = "agent-framework", agent_name = Options.AgentName,
                    team = Options.Team, agent_version = Version, install_source = "manual" }),
                // Numbered when captured (seq), so the Console keeps this process's order instead of numbering
                // events as their requests arrive.
                ["session"] = Wire.Node(new { agent_id = options.AgentId, agent_type = options.AgentType, session_id = options.SessionId ?? GateSession.Current ?? _session,
                    seq, call_id = string.IsNullOrEmpty(options.CallId) ? null : options.CallId, correlation_id = options.CorrelationId,
                    parent_event_id = options.ParentEventId, repo = options.Repo, source_trust = options.SourceTrust, permission_mode = options.PermissionMode }),
                ["collector"] = Wire.Node(new { collector_id = Options.CollectorId ?? $"{Options.WorkstationId}:ggate-dotnet-sdk",
                    collector_type = "sdk", name = "ggate-dotnet-sdk", version = Version,
                    mode = wait ? "enforce" : "audit", labels,
                    platform = new { os = OperatingSystem.IsMacOS() ? "macos" : OperatingSystem.IsWindows() ? "windows" : "linux",
                        arch = RuntimeInformation.ProcessArchitecture switch { Architecture.Arm64 => "aarch64", Architecture.X64 => "x86_64", var a => a.ToString().ToLowerInvariant() } } }),
                ["source"] = Wire.Node(new { surface = "api", client = options.Framework, provider = options.Provider,
                    model = options.Model, conversation_id = options.ConversationId, request_id = options.RequestId, detail = options.SourceDetail }),
                ["payload"] = payload },
            ["redaction"] = Wire.Node(new { redaction_count = redactions, content_sha256 = Options.Redact ?
                Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(primaryText))).ToLowerInvariant() : null }) };
        if (download is not null) request["downloads"] = new JsonArray(download);
        RemoveNulls(request);
        Decision decision;
        if (wait) decision = await SendAsync(request, ct);
        else
        {
            Interlocked.Increment(ref _pending);
            if (!_queue.Writer.TryWrite(request))
            {
                Interlocked.Decrement(ref _pending);
                return Decision.Unavailable("Audit queue is full; event was not delivered");
            }
            decision = Decision.Pass();
        }
        if (decision.Contained && decision.Blocked) throw new GateAgentContainedException(decision);
        if (options.Enforce && decision.Blocked) throw new GateBlockedException(decision);
        return decision;
    }

    private static readonly object StampLock = new();
    private static long _lastSeq;

    /// <summary>The capture time and order number (<c>session.seq</c>) of the next event, read together. The
    /// Console orders a session by (timestamp, seq) and keeps timestamps to the millisecond, so the order number
    /// is what orders two events captured in the same millisecond, however their requests arrive. It follows the
    /// Console's own rule: the Unix time in microseconds, or one more than the last number handed out when that is
    /// larger. Numbers grow strictly in capture order in this process, and continue above an earlier run's as long
    /// as the clock did not step back.</summary>
    private static (DateTimeOffset At, long Seq) NextStamp()
    {
        lock (StampLock)
        {
            var at = DateTimeOffset.UtcNow;
            _lastSeq = Math.Max((at.UtcTicks - DateTimeOffset.UnixEpoch.UtcTicks) / 10, _lastSeq + 1);
            return (at, _lastSeq);
        }
    }

    /// <summary>Track the Kill Switch. Only a real Console answer can set or clear the lock.</summary>
    private Decision Observe(Decision decision, (string? User, string Framework) subject)
    {
        if (decision.Contained) _locks[subject] = decision;
        else if (!decision.FailOpen && decision.ModelStatus is null) _locks.TryRemove(subject, out _);
        else if (_locks.TryGetValue(subject, out var held))
            return Decision.KillSwitchHeld(held, "the Console has not confirmed a release");
        return decision;
    }

    /// <summary>The Console gave no answer: fail open, unless a known lock has not been released or the Console
    /// is down and its settings block events until it is back.</summary>
    private Decision Unavailable(string message, (string? User, string Framework) subject, bool outage = false) =>
        _locks.TryGetValue(subject, out var held) ? Decision.KillSwitchHeld(held, "the Console has not confirmed a release")
        : outage && OutageBlocks(subject.User) ? Decision.ConsoleOutage()
        : Decision.Unavailable(message);

    /// <summary>Remember the Console's outage answer from an answered scan. Older Consoles omit it.</summary>
    private void Learn(Decision decision, string? user)
    {
        if (decision.ConsoleOutageFallback is { } fallback) _outageFallbackBlocks = fallback == "block";
        if (decision.ConsoleOutageAction is not { } action) return;
        // Bounded: past the cap, start over from the fallback rather than grow without limit.
        if (_outageBlocks.Count >= MaxOutageSubjects) _outageBlocks.Clear();
        _outageBlocks[user ?? ""] = action == "block";
    }

    /// <summary>No connection at all (DNS, refused, reset, TLS), or a gateway answering for a Console that is down.
    /// A budget timeout is not: the Console may still have been working on the scan.</summary>
    private static bool IsConsoleUnreachable(Exception ex) =>
        ex is ConsoleUnreachableException || ex is HttpRequestException { StatusCode: null };

    private static (string? User, string Framework) Subject(string? user, string framework) =>
        (user?.Trim().ToLowerInvariant(), Regex.Replace(framework.ToLowerInvariant(), "[^a-z0-9]+", "-").Trim('-'));

    private async Task<Decision> SendAsync(JsonObject request, CancellationToken ct)
    {
        // Read queued identity from the event, never from the queue worker's ambient context.
        var subject = Subject(request["event"]!["identity"]!["user"]?.GetValue<string>(),
            request["event"]!["source"]!["client"]!.GetValue<string>());
        if (string.IsNullOrWhiteSpace(Options.ConsoleUrl) || string.IsNullOrWhiteSpace(Options.ResolveApiKey()))
            return Unavailable("GGATE_CONSOLE_URL and GGATE_API_KEY are required to scan", subject);
        if (DateTimeOffset.UtcNow.UtcTicks < Interlocked.Read(ref _retryAfter))
            return Unavailable("Console unavailable (cooling down after failure)", subject, _cooldownOutage);
        using var budget = CancellationTokenSource.CreateLinkedTokenSource(ct);
        budget.CancelAfter(request.ContainsKey("downloads") && Options.Timeout < MinDownloadTimeout ? MinDownloadTimeout : Options.Timeout);
        try
        {
            var token = await TokenAsync(null, budget.Token);
            var eventId = request["event"]!["id"]!.GetValue<string>();
            using var first = await PostAsync("/api/v1/scan", request, token, budget.Token);
            JsonObject result;
            if (first.StatusCode == HttpStatusCode.Unauthorized)
            {
                token = await TokenAsync(token, budget.Token);
                using var retry = await PostAsync("/api/v1/scan", request, token, budget.Token);
                result = await ReadAsync(retry, budget.Token, eventId);
            }
            else result = await ReadAsync(first, budget.Token, eventId);
            var decision = Decision.FromJson(result);
            Learn(decision, subject.User);
            _cooldownOutage = false;
            Interlocked.Exchange(ref _retryAfter, decision.FailOpen && decision.ModelStatus is null ? (DateTimeOffset.UtcNow + Options.Cooldown).UtcTicks : 0);
            return Observe(decision, subject);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch (Exception ex) when (ex is HttpRequestException or OperationCanceledException or System.Text.Json.JsonException or InvalidOperationException)
        {
            var outage = IsConsoleUnreachable(ex);
            _cooldownOutage = outage;
            Interlocked.Exchange(ref _retryAfter, (DateTimeOffset.UtcNow + Options.Cooldown).UtcTicks);
            return Unavailable($"Console scan unavailable ({ex.GetType().Name})", subject, outage);
        }
    }

    private async Task<string> TokenAsync(string? rejectedToken, CancellationToken ct)
    {
        await _authLock.WaitAsync(ct);
        try
        {
            var key = Options.ResolveApiKey();
            if (key != _credential) { _credential = key; _accessToken = null; _refreshToken = null; }
            if (_accessToken is not null && _accessToken != rejectedToken && _expires > DateTimeOffset.UtcNow.AddSeconds(60)) return _accessToken;
            if (_refreshToken is not null)
            {
                using var response = await PostAsync("/api/v1/detection-engine/token/refresh", new JsonObject { ["refresh_token"] = _refreshToken }, null, ct);
                if (response.StatusCode is not (HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden))
                    return AcceptToken(await ReadAsync(response, ct));
                _refreshToken = null;
            }
            using var exchange = new HttpRequestMessage(HttpMethod.Post, Options.ConsoleUrl!.TrimEnd('/') + "/api/v1/detection-engine/token");
            exchange.Headers.Add("x-api-key", key);
            using var exchanged = await _http.SendAsync(exchange, ct);
            return AcceptToken(await ReadAsync(exchanged, ct));
        }
        finally { _authLock.Release(); }
    }

    private string AcceptToken(JsonObject data)
    {
        var token = data["access_token"]?.GetValue<string>();
        if (string.IsNullOrWhiteSpace(token)) throw new InvalidOperationException("Missing access token");
        _accessToken = token; _refreshToken = data["refresh_token"]?.GetValue<string>();
        _expires = DateTimeOffset.UtcNow.AddSeconds(data["expires_in"]?.GetValue<double>() ?? 3600);
        return token;
    }

    private Task<HttpResponseMessage> PostAsync(string path, JsonObject body, string? token, CancellationToken ct)
    {
        return Send();
        async Task<HttpResponseMessage> Send()
        {
            using var request = new HttpRequestMessage(HttpMethod.Post, Options.ConsoleUrl!.TrimEnd('/') + path) { Content = JsonContent.Create(body) };
            if (token is not null) request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
            return await _http.SendAsync(request, ct);
        }
    }
    private static async Task<JsonObject> ReadAsync(HttpResponseMessage response, CancellationToken ct, string? eventId = null)
    {
        if (response.StatusCode is HttpStatusCode.BadGateway or HttpStatusCode.ServiceUnavailable or HttpStatusCode.GatewayTimeout)
        {
            var body = await response.Content.ReadAsStringAsync(ct);
            if (!body.TrimStart().StartsWith('{')) throw new ConsoleUnreachableException(response.StatusCode);
            if (eventId is not null && response.StatusCode is (HttpStatusCode.ServiceUnavailable or HttpStatusCode.GatewayTimeout)
                && JsonNode.Parse(body) is JsonObject partial && PartialScan(partial, eventId) is { } resolved)
                return resolved;
        }
        response.EnsureSuccessStatusCode();
        return await response.Content.ReadFromJsonAsync<JsonObject>(ct) ?? throw new InvalidOperationException("Empty Console response");
    }
    // Only the Console's decision resolved for this exact event is authoritative on a partial scan.
    private static JsonObject? PartialScan(JsonObject result, string eventId)
    {
        if (result["event_id"]?.GetValue<string>() != eventId || result["policy_resolved"]?.GetValue<bool>() != true
            || result["decision"] is not JsonObject decision || decision["kind"]?.GetValue<string>() is not (null or "verdict")
            || decision["verdict"]?.GetValue<string>() is not ("pass" or "warn" or "block" or "system")
            || decision["message"]?.GetValue<string>() is null || decision["fail_open"]?.GetValue<bool>() is not { } failOpen)
            return null;
        decision["fail_open"] = failOpen || decision["verdict"]!.GetValue<string>() != "block";
        decision["model_status"] = result["model_status"]?.DeepClone() ?? new JsonObject { ["state"] = "unknown" };
        decision["pipeline_status"] = result["pipeline_status"]?.DeepClone();
        decision["document_intelligence"] = result["document_intelligence"]?.DeepClone();
        decision["agent_notice"] = result["agent_notice"]?.DeepClone();
        return decision;
    }

    private async Task DrainAsync()
    {
        try
        {
            await foreach (var request in _queue.Reader.ReadAllAsync(_shutdown.Token))
                try { await SendAsync(request, _shutdown.Token); } finally { Interlocked.Decrement(ref _pending); }
        }
        catch (OperationCanceledException) when (_shutdown.IsCancellationRequested) { }
    }
    public async Task<bool> FlushAsync(TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        var deadline = DateTimeOffset.UtcNow + (timeout ?? TimeSpan.FromSeconds(3));
        while (Interlocked.Read(ref _pending) > 0)
        {
            if (DateTimeOffset.UtcNow >= deadline) return false;
            await Task.Delay(10, cancellationToken);
        }
        return true;
    }
    public async ValueTask DisposeAsync()
    {
        if (_disposed) return;
        _disposed = true; _queue.Writer.TryComplete();
        await FlushAsync(); _shutdown.Cancel(); await _worker;
        _shutdown.Dispose(); _authLock.Dispose(); if (_ownsHttp) _http.Dispose();
    }

    private static readonly Regex[] Secrets = [
        new(@"sk-[A-Za-z0-9_-]{20,}|AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{36,}|xox[baprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{35}", RegexOptions.Compiled, TimeSpan.FromSeconds(1)),
        new("(api[_-]?key|token|secret|password)\\s*[:=]\\s*['\"]?[^'\"\\s]{8,}", RegexOptions.IgnoreCase | RegexOptions.Compiled, TimeSpan.FromSeconds(1)),
        new(@"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----", RegexOptions.Compiled, TimeSpan.FromSeconds(1)) ];
    private static void RemoveNulls(JsonNode node)
    {
        if (node is JsonObject obj)
            foreach (var (key, value) in obj.ToArray())
                if (value is null) obj.Remove(key); else RemoveNulls(value);
        else if (node is JsonArray array)
            foreach (var value in array) if (value is not null) RemoveNulls(value);
    }
    // The arguments a tool result carries: enough to name the record its call read, never a file body.
    private const int MaxArgumentChars = 2048, MaxArguments = 32;

    /// <summary>The top-level string and number arguments of a tool call, sent with its result so the Console can
    /// name the record the call read (<c>owner</c>/<c>repo</c>/<c>issue_number</c>, <c>issueIdOrKey</c>) when the
    /// output does not. Long strings (file contents, message bodies) and nested values stay on the call's own
    /// event.</summary>
    internal static JsonObject? CallArguments(object? input)
    {
        JsonNode? node;
        try
        {
            node = input is string text ? (text.TrimStart().StartsWith('{') ? JsonNode.Parse(text) : null) : Wire.Node(input);
        }
        catch (Exception e) when (e is System.Text.Json.JsonException or NotSupportedException) { return null; }
        if (node is not JsonObject args) return null;
        var kept = new JsonObject();
        foreach (var (key, value) in args)
        {
            if (kept.Count >= MaxArguments) break;
            if (value is not JsonValue scalar) continue;
            var keep = scalar.GetValueKind() switch {
                System.Text.Json.JsonValueKind.String => scalar.GetValue<string>().Length <= MaxArgumentChars,
                System.Text.Json.JsonValueKind.Number => true,
                _ => false };
            if (keep) kept[key] = scalar.DeepClone();
        }
        return kept.Count > 0 ? kept : null;
    }

    private static string Redact(string text, out int count)
    {
        count = 0;
        foreach (var regex in Secrets) { count += regex.Matches(text).Count; text = regex.Replace(text, "[REDACTED]"); }
        return text;
    }

    private static void Redact(JsonNode node, ref int count)
    {
        IEnumerable<(string? Key, int Index, JsonNode? Value)> children = node is JsonObject obj
            ? obj.Select(x => ((string?)x.Key, 0, x.Value)).ToArray()
            : node is JsonArray arr ? arr.Select((x, i) => ((string?)null, i, x)).ToArray() : [];
        foreach (var (key, index, value) in children)
        {
            if (value is JsonValue scalar && scalar.TryGetValue<string>(out var text))
            {
                text = Redact(text, out var found);
                count += found;
                if (key is not null) node[key] = text; else node[index] = text;
            }
            else if (value is not null) Redact(value, ref count);
        }
    }
}
