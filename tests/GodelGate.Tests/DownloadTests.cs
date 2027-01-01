using System.Diagnostics;
using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using Xunit;

namespace GodelGate.Tests;

public sealed class DownloadTests
{
    private const string Url = "https://example.test/tool.tar.gz";

    private static GateOptions Options => new() { AgentName = "Test agent", Team = "Tests",
        ConsoleUrl = "https://gate.example.test", ApiKey = "test-key", Cooldown = TimeSpan.Zero };

    /// <summary>Answers a scan with what <c>answer</c> says about its payload: by default, a pass.</summary>
    private sealed class ConsoleHandler(Func<JsonObject, JsonObject?>? answer = null) : HttpMessageHandler
    {
        public List<JsonObject> Requests { get; } = [];
        public TimeSpan Delay;
        public bool Fail;
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            if (Fail) throw new HttpRequestException("test outage");
            if (request.RequestUri!.AbsolutePath.EndsWith("/token"))
                return Json(new JsonObject { ["access_token"] = "access", ["refresh_token"] = "refresh", ["expires_in"] = 3600 });
            var body = (await request.Content!.ReadFromJsonAsync<JsonObject>(ct))!;
            Requests.Add(body);
            await Task.Delay(Delay, ct);
            return Json(answer?.Invoke(body["event"]!["payload"]!.AsObject()) ?? Reply("pass"));
        }
        private static HttpResponseMessage Json(JsonObject body) => new(HttpStatusCode.OK) { Content = JsonContent.Create(body) };
    }

    private static JsonObject Reply(string verdict, string? notice = null)
    {
        var reply = new JsonObject { ["verdict"] = verdict, ["message"] = "policy decision" };
        if (notice is not null) reply["agent_notice"] = notice;
        return reply;
    }

    [Fact]
    public async Task NoticeIsOnTheDecisionAndIsTheMessageOfABlock()
    {
        var reply = Reply("block", "Ask the user about this file.");
        using var http = new HttpClient(new ConsoleHandler(_ => reply));
        await using var gate = new GateClient(Options, http);
        Assert.Equal("Ask the user about this file.", (await gate.ScanDownloadAsync([1], "a.bin", Url)).AgentNotice);
        var blocked = await Assert.ThrowsAsync<GateBlockedException>(() =>
            gate.ScanDownloadAsync([1], "a.bin", Url, new ScanOptions { Enforce = true }));
        Assert.Equal("Ask the user about this file.", blocked.Message);
        Assert.Equal("policy decision", blocked.Decision.Message);

        // An older Console sends no notice.
        reply = Reply("block");
        blocked = await Assert.ThrowsAsync<GateBlockedException>(() => gate.ScanDownloadAsync([1], "a.bin", Url, new ScanOptions { Enforce = true }));
        Assert.Null(blocked.Decision.AgentNotice);
        Assert.Equal("policy decision", blocked.Message);

        reply["agent_notice"] = 1;
        Assert.Null((await gate.ScanDownloadAsync([1], "a.bin", Url)).AgentNotice);
        reply["agent_notice"] = "";
        Assert.Null((await gate.ScanDownloadAsync([1], "a.bin", Url)).AgentNotice);
    }

    [Fact]
    public async Task OnlyADownloadGoesBesideItsEvent()
    {
        using var handler = new ConsoleHandler();
        using var http = new HttpClient(handler);
        await using var gate = new GateClient(Options, http);
        await gate.ScanToolCallAsync("run", new { command = "ls" });
        await gate.ScanDownloadAsync([1], "a.bin", Url);
        Assert.Equal(["event", "redaction"], handler.Requests[0].Select(field => field.Key));
        Assert.Equal(["event", "redaction", "downloads"], handler.Requests[1].Select(field => field.Key));
    }

    /// <summary>A network response: no length, and read in small pieces.</summary>
    private sealed class NetworkStream(byte[] content) : MemoryStream(content)
    {
        public override bool CanSeek => false;
        public override long Length => throw new NotSupportedException();
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
            base.ReadAsync(buffer[..Math.Min(buffer.Length, 3)], cancellationToken);
    }

    [Fact]
    public async Task DownloadSendsTheFileBesideAFileWrite()
    {
        using var handler = new ConsoleHandler();
        using var http = new HttpClient(handler);
        await using var gate = new GateClient(Options, http);
        var content = Encoding.UTF8.GetBytes("#!/bin/sh\necho hello");
        var path = Path.Combine(Path.GetTempPath(), Guid.NewGuid() + ".txt");
        await File.WriteAllBytesAsync(path, content);
        try { await gate.ScanDownloadAsync(path, Url, new ScanOptions { SessionId = "session" }); }
        finally { File.Delete(path); }
        using var stream = new NetworkStream(content);
        await gate.ScanDownloadAsync(stream, "tool.pdf", Url);
        Assert.True(stream.CanRead);
        await gate.ScanDownloadAsync(content, "tool", Url);

        var expected = (string name, string? mime) => new JsonObject {
            ["filename"] = name, ["mime_type"] = mime, ["size"] = content.Length,
            ["sha256"] = Convert.ToHexString(SHA256.HashData(content)).ToLowerInvariant(), ["capture"] = "content",
            ["content_base64"] = Convert.ToBase64String(content), ["truncated"] = false, ["downloaded_from"] = Url };
        var unknownType = expected("tool", null);
        unknownType.Remove("mime_type");
        foreach (var (request, name, file) in new[] {
            (handler.Requests[0], path, expected(Path.GetFileName(path), "text/plain")),
            (handler.Requests[1], "tool.pdf", expected("tool.pdf", "application/pdf")),
            (handler.Requests[2], "tool", unknownType) })
        {
            Assert.True(JsonNode.DeepEquals(new JsonArray(file), request["downloads"]), request["downloads"]!.ToJsonString());
            var payload = new JsonObject { ["surface"] = "file_write", ["path"] = name, ["action"] = "write", ["content_len"] = content.Length };
            Assert.True(JsonNode.DeepEquals(payload, request["event"]!["payload"]), request["event"]!["payload"]!.ToJsonString());
            Assert.Equal("pre", request["event"]!["phase"]!.GetValue<string>());
        }
        Assert.Equal("session", handler.Requests[0]["event"]!["session"]!["session_id"]!.GetValue<string>());
    }

    [Fact]
    public async Task DownloadSendsTheFirst16MiBWithTheSizeAndHashOfTheWholeFile()
    {
        using var handler = new ConsoleHandler();
        using var http = new HttpClient(handler);
        await using var gate = new GateClient(Options, http);
        const int limit = 16 * 1024 * 1024;
        var content = new byte[limit + 5];
        content[limit - 1] = 1;
        content[^1] = 2;
        await gate.ScanDownloadAsync(content[..limit], "exact.bin", Url);
        await gate.ScanDownloadAsync(content, "large.bin", Url);
        var (exact, large) = (handler.Requests[0]["downloads"]![0]!, handler.Requests[1]["downloads"]![0]!);
        Assert.False(exact["truncated"]!.GetValue<bool>());
        Assert.True(large["truncated"]!.GetValue<bool>());
        Assert.Equal(limit + 5, large["size"]!.GetValue<int>());
        Assert.Equal(Convert.ToHexString(SHA256.HashData(content)).ToLowerInvariant(), large["sha256"]!.GetValue<string>());
        Assert.Equal(exact["content_base64"]!.GetValue<string>(), large["content_base64"]!.GetValue<string>());
        Assert.Equal(content[..limit], Convert.FromBase64String(large["content_base64"]!.GetValue<string>()));
    }

    [Fact]
    public async Task RedactionMasksTheDownloadsUrlAndNotItsContent()
    {
        using var handler = new ConsoleHandler();
        using var http = new HttpClient(handler);
        await using var gate = new GateClient(Options with { Redact = true }, http);
        var content = Encoding.UTF8.GetBytes("password=abcdefghijk");
        await gate.ScanDownloadAsync(content, "settings.txt", Url + "?token=abcdefghijk");
        var file = handler.Requests.Single()["downloads"]![0]!;
        Assert.Equal(Url + "?[REDACTED]", file["downloaded_from"]!.GetValue<string>());
        Assert.Equal(content, Convert.FromBase64String(file["content_base64"]!.GetValue<string>()));
        Assert.Equal(0, handler.Requests.Single()["redaction"]!["redaction_count"]!.GetValue<int>());
    }

    private sealed class Warnings : TraceListener
    {
        public List<string?> Lines { get; } = [];
        public override void Write(string? message) { }
        public override void WriteLine(string? message) { lock (Lines) Lines.Add(message); }
    }

    [Fact]
    public async Task UnreadableDownloadIsReportedNotThrownAndRulesForItsPathStillApply()
    {
        var verdict = "warn";
        using var handler = new ConsoleHandler(_ => Reply(verdict));
        using var http = new HttpClient(handler);
        await using var gate = new GateClient(Options, http);
        using var warnings = new Warnings();
        Trace.Listeners.Add(warnings);
        try
        {
            var missing = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString(), "tool.exe");
            foreach (var path in new[] { missing, Path.GetTempPath(), "bad\0path" })
            {
                var decision = await gate.ScanDownloadAsync(path, Url);
                Assert.Equal("warn", decision.Verdict);
                Assert.True(decision.FailOpen);
                Assert.Equal(path, handler.Requests[^1]["event"]!["payload"]!["path"]!.GetValue<string>());
                Assert.Null(handler.Requests[^1]["downloads"]);
            }
            lock (warnings.Lines) Assert.Contains(warnings.Lines, line => line!.Contains(missing));
            verdict = "block";
            Assert.False((await gate.ScanDownloadAsync(missing, Url)).FailOpen);
            await Assert.ThrowsAsync<GateBlockedException>(() => gate.ScanDownloadAsync(missing, Url, new ScanOptions { Enforce = true }));
        }
        finally { Trace.Listeners.Remove(warnings); }
    }

    [Fact]
    public async Task DownloadWaitsAndFailsOpenLikeOtherScans()
    {
        using var handler = new ConsoleHandler(_ => Reply("block", "Do not open the file."));
        using var http = new HttpClient(handler);
        await using (var gate = new GateClient(Options, http))
        {
            var blocked = await Assert.ThrowsAsync<GateBlockedException>(() => gate.ScanDownloadAsync([1], "a.bin", Url, new ScanOptions { Enforce = true }));
            Assert.Equal("Do not open the file.", blocked.Message);
            handler.Fail = true;
            Assert.True((await gate.ScanDownloadAsync([1], "a.bin", Url)).FailOpen);
            handler.Fail = false;
            using var cancelled = new CancellationTokenSource();
            cancelled.Cancel();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => gate.ScanDownloadAsync([1], "a.bin", Url, cancellationToken: cancelled.Token));
        }
        handler.Requests.Clear();
        await using (var audit = new GateClient(Options with { Mode = ScanMode.Audit }, http))
        {
            Assert.Equal("pass", (await audit.ScanDownloadAsync([1], "a.bin", Url)).Verdict);
            Assert.True(await audit.FlushAsync());
            Assert.Single(handler.Requests);
        }
        await using var disabled = new GateClient(Options with { Enabled = false }, http);
        Assert.False((await disabled.ScanDownloadAsync("missing", Url)).FailOpen);
        Assert.Single(handler.Requests);
    }

    [Fact]
    public async Task OnlyADownloadOutlivesAShortTimeout()
    {
        using var handler = new ConsoleHandler { Delay = TimeSpan.FromMilliseconds(600) };
        using var http = new HttpClient(handler);
        await using var gate = new GateClient(Options with { Timeout = TimeSpan.FromMilliseconds(200) }, http);
        Assert.False((await gate.ScanDownloadAsync([1], "a.bin", Url)).FailOpen);
        Assert.True((await gate.ScanPromptAsync("hello")).FailOpen);
        Assert.False((await gate.ScanDownloadAsync([1], "a.bin", Url)).FailOpen);
    }
}
