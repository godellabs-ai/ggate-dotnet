using System.Diagnostics;
using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using AutoGen.Core;
using GodelGate.AI;
using GodelGate.AutoGen;
using GodelGate.SemanticKernel;
using Microsoft.Extensions.AI;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.SemanticKernel;
using Xunit;
using FunctionCallContent = Microsoft.Extensions.AI.FunctionCallContent;
using FunctionResultContent = Microsoft.Extensions.AI.FunctionResultContent;
using TextContent = Microsoft.Extensions.AI.TextContent;

namespace GodelGate.Tests;

public sealed class PackageAndDownloadTests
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
        public IEnumerable<JsonObject> Payloads(string surface) =>
            Requests.Select(request => request["event"]!["payload"]!.AsObject()).Where(payload => payload["surface"]!.GetValue<string>() == surface);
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

    /// <summary>Warns about a call that installs lodash, and about a result that installed minimist.</summary>
    private static JsonObject? WarnAboutPackages(JsonObject payload)
    {
        var text = payload.ToJsonString();
        return payload["surface"]!.GetValue<string>() switch {
            "mcp_tool" when text.Contains("lodash") => Reply("warn", "CALL NOTICE"),
            "tool_result" when payload["output"]!.GetValue<string>().Contains("minimist") => Reply("warn", "RESULT NOTICE"),
            _ => null };
    }

    [Fact]
    public async Task NoticeIsOnTheDecisionAndIsTheMessageOfABlock()
    {
        var reply = Reply("block", "Ask the user about lodash.");
        using var http = new HttpClient(new ConsoleHandler(_ => reply));
        await using var gate = new GateClient(Options, http);
        Assert.Equal("Ask the user about lodash.", (await gate.ScanShellAsync("npm i lodash@4.17.20")).AgentNotice);
        var blocked = await Assert.ThrowsAsync<GateBlockedException>(() =>
            gate.ScanShellAsync("npm i lodash@4.17.20", options: new ScanOptions { Enforce = true }));
        Assert.Equal("Ask the user about lodash.", blocked.Message);
        Assert.Equal("policy decision", blocked.Decision.Message);

        // An older Console sends no notice.
        reply = Reply("block");
        blocked = await Assert.ThrowsAsync<GateBlockedException>(() => gate.ScanShellAsync("rm -rf /", options: new ScanOptions { Enforce = true }));
        Assert.Null(blocked.Decision.AgentNotice);
        Assert.Equal("policy decision", blocked.Message);

        reply["agent_notice"] = 1;
        Assert.Null((await gate.ScanShellAsync("ls")).AgentNotice);
        reply["agent_notice"] = "";
        Assert.Null((await gate.ScanShellAsync("ls")).AgentNotice);
    }

    [Fact]
    public async Task ToolCallsShowTheirArgumentsInTheEventAndSendNothingBesideIt()
    {
        using var handler = new ConsoleHandler();
        using var http = new HttpClient(handler);
        await using var gate = new GateClient(Options, http);
        await gate.ScanToolCallAsync("run", new { command = "npm i lodash" });
        await gate.ScanToolCallAsync("write", new Dictionary<string, object?> { ["filePath"] = "requirements.txt", ["content"] = "requests==2.19.0" });
        await gate.ScanToolCallAsync("search", new { query = "npm i lodash" });
        await gate.ScanToolResultAsync("run", "added 1 package", new ScanOptions { Wait = true, ToolInput = new { command = "npm i lodash" } });
        await gate.ScanPromptAsync("hello");
        Assert.All(handler.Requests, request => Assert.Equal(["event", "redaction"], request.Select(field => field.Key)));
        Assert.Equal(["{\"command\":\"npm i lodash\"}", "{\"filePath\":\"requirements.txt\",\"content\":\"requests==2.19.0\"}", "{\"query\":\"npm i lodash\"}"],
            handler.Payloads("mcp_tool").Select(payload => payload["input_summary"]!.ToJsonString()));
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

    /// <summary>A model that gives these replies in turn and remembers the messages it was sent.</summary>
    private sealed class ScriptedChat(params AIContent[][] replies) : IChatClient
    {
        public List<List<ChatMessage>> Sent { get; } = [];
        public string? ConversationId;
        private AIContent[] Next(IEnumerable<ChatMessage> messages)
        {
            Sent.Add([.. messages]);
            return replies[Math.Min(Sent.Count, replies.Length) - 1];
        }
        public Task<ChatResponse> GetResponseAsync(IEnumerable<ChatMessage> messages, ChatOptions? options = null, CancellationToken cancellationToken = default) =>
            Task.FromResult(new ChatResponse(new ChatMessage(ChatRole.Assistant, [.. Next(messages)])) { ConversationId = ConversationId });
        public async IAsyncEnumerable<ChatResponseUpdate> GetStreamingResponseAsync(IEnumerable<ChatMessage> messages, ChatOptions? options = null,
            [System.Runtime.CompilerServices.EnumeratorCancellation] CancellationToken cancellationToken = default)
        {
            foreach (var content in Next(messages))
            {
                await Task.Yield();
                yield return new ChatResponseUpdate(ChatRole.Assistant, [content]) { ConversationId = ConversationId };
            }
        }
        public object? GetService(Type serviceType, object? serviceKey = null) =>
            serviceType == typeof(ChatClientMetadata) ? new ChatClientMetadata("test") : null;
        public void Dispose() { }

        /// <summary>The tool results sent with one of the calls, by call id.</summary>
        public Dictionary<string, object?> Results(int call) =>
            Sent[call].SelectMany(message => message.Contents).OfType<FunctionResultContent>().ToDictionary(result => result.CallId, result => result.Result);
    }

    private static FunctionCallContent Call(string id, string command, string name = "run") =>
        new(id, name, new Dictionary<string, object?> { ["command"] = command });

    private static AIFunction Run => AIFunctionFactory.Create((string command) => "ran " + command, "run");

    [Theory]
    [InlineData(false, null)]
    [InlineData(true, null)]
    [InlineData(false, "conversation")]
    [InlineData(true, "conversation")]
    public async Task ChatClientAddsEachNoticeToItsOwnResultOnce(bool streamed, string? conversation)
    {
        using var handler = new ConsoleHandler(WarnAboutPackages);
        using var http = new HttpClient(handler);
        await using var gate = new GateClient(Options, http);
        var model = new ScriptedChat(
            [Call("1", "npm i lodash"), Call("2", "ls"), Call("3", "npm i lodash minimist")],
            [Call("4", "npm i minimist")],
            [new TextContent("done")]) { ConversationId = conversation };
        using var chat = model.AsBuilder().UseFunctionInvocation().UseGodelGate(gate).Build();
        var options = new ChatOptions { Tools = [Run] };
        List<ChatMessage> answer;
        if (streamed)
        {
            var updates = new List<ChatResponseUpdate>();
            await foreach (var update in chat.GetStreamingResponseAsync("go", options)) updates.Add(update);
            answer = [.. updates.ToChatResponse().Messages];
        }
        else answer = [.. (await chat.GetResponseAsync("go", options)).Messages];

        void Check(int call, string id, string expected) => Assert.Equal(expected, model.Results(call)[id]?.ToString());
        Check(1, "1", "ran npm i lodash\n\nCALL NOTICE");
        Check(1, "2", "ran ls");
        Check(1, "3", "ran npm i lodash minimist\n\nCALL NOTICE\n\nRESULT NOTICE");
        Check(2, "4", "ran npm i minimist\n\nRESULT NOTICE");
        // The history is sent again with the next step, unless the provider keeps the conversation.
        if (conversation is null) Check(2, "3", "ran npm i lodash minimist\n\nCALL NOTICE\n\nRESULT NOTICE");
        else Assert.Equal(["4"], model.Results(2).Keys);
        // The application keeps the results its tools gave.
        Assert.Equal(["ran npm i lodash", "ran ls", "ran npm i lodash minimist", "ran npm i minimist"],
            answer.SelectMany(message => message.Contents).OfType<FunctionResultContent>().Select(result => result.Result?.ToString()));
        Assert.All(handler.Requests, request => Assert.Null(request["tool_input"]));
        Assert.Equal("{\"command\":\"npm i lodash\"}", handler.Payloads("mcp_tool").First()["input_summary"]!.ToJsonString());
    }

    [Fact]
    public async Task ChatClientKeepsNoticesOfConversationsWithTheSameCallIdApart()
    {
        using var http = new HttpClient(new ConsoleHandler(WarnAboutPackages));
        await using var gate = new GateClient(Options, http);
        var model = new ScriptedChat([Call("1", "npm i lodash")], [Call("1", "ls")], [new TextContent("done")]);
        using var chat = model.AsBuilder().UseGodelGate(gate).Build();
        List<ChatMessage> first = [new(ChatRole.User, "one")], second = [new(ChatRole.User, "two")];
        foreach (var history in new[] { first, second }) history.AddMessages(await chat.GetResponseAsync(history));
        // A result in a message of its own, sent twice as an application does after a failure.
        foreach (var history in new[] { second, first, first })
        {
            if (history[^1].Role != ChatRole.Tool) history.Add(new(ChatRole.Tool, [new FunctionResultContent("1", "ran")]));
            await chat.GetResponseAsync(history);
        }
        Assert.Equal(["ran", "ran\n\nCALL NOTICE", "ran\n\nCALL NOTICE"], new[] { 2, 3, 4 }.Select(call => model.Results(call)["1"]));
    }

    [Fact]
    public async Task ChatClientAddsANoticeToResultsThatAreNotText()
    {
        using var http = new HttpClient(new ConsoleHandler(WarnAboutPackages));
        await using var gate = new GateClient(Options, http);
        var image = new DataContent(new byte[] { 1 }, "image/png");
        var results = new Dictionary<string, object?> {
            ["object"] = new { exit_code = 0 }, ["json"] = JsonSerializer.SerializeToElement(new { exit_code = 0 }),
            ["image"] = image, ["contents"] = new AIContent[] { image }, ["none"] = null };
        var model = new ScriptedChat([.. results.Keys.Select(id => Call(id, "npm i lodash"))], [new TextContent("done")]);
        using var chat = model.AsBuilder().UseGodelGate(gate).Build();
        List<ChatMessage> history = [new(ChatRole.User, "go")];
        history.AddMessages(await chat.GetResponseAsync(history));
        // One message for each result of the parallel calls.
        history.AddRange(results.Select(result => new ChatMessage(ChatRole.Tool, [new FunctionResultContent(result.Key, result.Value)])));
        await chat.GetResponseAsync(history);

        var sent = model.Results(1);
        foreach (var id in new[] { "object", "json" })
        {
            var parts = Assert.IsType<string>(sent[id]).Split("\n\n");
            Assert.True(JsonNode.DeepEquals(new JsonObject { ["exit_code"] = 0 }, JsonNode.Parse(parts[0])));
            Assert.Equal("CALL NOTICE", parts[1]);
        }
        foreach (var id in new[] { "image", "contents" })
        {
            var contents = Assert.IsAssignableFrom<IEnumerable<AIContent>>(sent[id]).ToList();
            Assert.Same(image, contents[0]);
            Assert.Equal("CALL NOTICE", Assert.IsType<TextContent>(contents[1]).Text);
        }
        Assert.Equal("CALL NOTICE", sent["none"]);
    }

    [Fact]
    public async Task ChatClientLeavesTheMessagesAloneWithoutANotice()
    {
        // An older Console warns without a notice; the text of a block is for the application.
        foreach (var reply in new[] { Reply("warn"), Reply("pass"), Reply("block", "ASK THE USER") })
        {
            using var http = new HttpClient(new ConsoleHandler(_ => (JsonObject)reply.DeepClone()));
            await using var gate = new GateClient(Options, http);
            var model = new ScriptedChat([Call("1", "npm i lodash")], [new TextContent("done")]);
            using var chat = model.AsBuilder().UseGodelGate(gate).Build();
            List<ChatMessage> history = [new(ChatRole.Assistant, [Call("1", "npm i lodash")]), new(ChatRole.Tool, [new FunctionResultContent("1", "ran")])];
            if (reply["verdict"]!.GetValue<string>() == "block")
            {
                Assert.Equal("ASK THE USER", (await Assert.ThrowsAsync<GateBlockedException>(() => chat.GetResponseAsync(history))).Message);
                continue;
            }
            await chat.GetResponseAsync(history);
            Assert.Same(history[1], model.Sent[0][1]);
        }
    }

    private sealed class ScriptedAgent(params IMessage[] replies) : IStreamingAgent
    {
        public string Name => "scripted";
        public List<List<IMessage>> Sent { get; } = [];
        public Task<IMessage> GenerateReplyAsync(IEnumerable<IMessage> messages, GenerateReplyOptions? options = null, CancellationToken cancellationToken = default)
        {
            Sent.Add([.. messages]);
            return Task.FromResult(replies[Math.Min(Sent.Count, replies.Length) - 1]);
        }
        public async IAsyncEnumerable<IMessage> GenerateStreamingReplyAsync(IEnumerable<IMessage> messages, GenerateReplyOptions? options = null,
            [System.Runtime.CompilerServices.EnumeratorCancellation] CancellationToken cancellationToken = default)
        {
            yield return await GenerateReplyAsync(messages, options, cancellationToken);
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AutoGenAddsEachNoticeToItsOwnResultOnce(bool streamed)
    {
        using var handler = new ConsoleHandler(WarnAboutPackages);
        using var http = new HttpClient(handler);
        await using var gate = new GateClient(Options, http);
        // AutoGen may give calls no id, or the function's name.
        var model = new ScriptedAgent(
            new ToolCallMessage([new ToolCall("run", "{\"command\":\"npm i lodash\"}"), new ToolCall("run", "{\"command\":\"ls\"}"),
                new ToolCall("run", "{\"command\":\"npm i lodash minimist\"}")], "scripted"),
            new TextMessage(Role.Assistant, "done", "scripted"));
        var functions = new FunctionCallMiddleware(functionMap: new Dictionary<string, Func<string, Task<string>>> {
            ["run"] = arguments => Task.FromResult("ran " + JsonNode.Parse(arguments)!["command"]) });
        var agent = model.RegisterGodelGate(gate).RegisterStreamingMiddleware(functions);
        List<IMessage> history = [new TextMessage(Role.User, "go")];
        for (var step = 0; step < 3; step++)
        {
            IMessage? reply = null;
            if (streamed) await foreach (var update in agent.GenerateStreamingReplyAsync(history)) reply = update;
            else reply = await agent.GenerateReplyAsync(history);
            // The last step sends the same history again, as an application does after a failure.
            if (step == 0) history.Add(reply!);
        }
        string?[] plain = ["ran npm i lodash", "ran ls", "ran npm i lodash minimist"];
        foreach (var sent in model.Sent.Skip(1))
            Assert.Equal([plain[0] + "\n\nCALL NOTICE", plain[1], plain[2] + "\n\nCALL NOTICE\n\nRESULT NOTICE"],
                Assert.IsType<ToolCallAggregateMessage>(sent[1]).Message2.ToolCalls.Select(call => call.Result));
        // The application keeps the results its tools gave.
        Assert.Equal(plain, Assert.IsType<ToolCallAggregateMessage>(history[1]).Message2.ToolCalls.Select(call => call.Result));
        Assert.All(handler.Requests, request => Assert.Null(request["tool_input"]));
        Assert.Equal("{\"command\":\"npm i lodash\"}", handler.Payloads("mcp_tool").First()["input_summary"]!.GetValue<string>());
    }

    [Fact]
    public async Task AutoGenAgentThatRunsAnothersCallPassesItsNoticeOn()
    {
        using var http = new HttpClient(new ConsoleHandler(WarnAboutPackages));
        await using var gate = new GateClient(Options, http);
        var caller = new ScriptedAgent(new ToolCallMessage([new ToolCall("run", "{\"command\":\"npm i lodash\"}") { ToolCallId = "1" }], "scripted"));
        var reader = new ScriptedAgent(new TextMessage(Role.Assistant, "done", "scripted"));
        IMessage[] prompt = [new TextMessage(Role.User, "go")];
        var call = await caller.RegisterGodelGate(gate).GenerateReplyAsync(prompt);
        IMessage[] Answered(IMessage calls, string arguments) => [.. prompt, calls,
            new ToolCallResultMessage([new ToolCall("run", arguments, "ran") { ToolCallId = "1" }], "tools")];
        var readerAgent = reader.RegisterGodelGate(gate);
        await readerAgent.GenerateReplyAsync(Answered(call, "{\"command\":\"npm i lodash\"}"));
        // Another call with the same id, and an older Console's warning, have no notice.
        await readerAgent.GenerateReplyAsync(Answered(new ToolCallMessage([new ToolCall("run", "{\"command\":\"ls\"}") { ToolCallId = "1" }]), "{\"command\":\"ls\"}"));
        Assert.Equal(["ran\n\nCALL NOTICE", "ran"], reader.Sent.Select(sent => sent[2].GetContent()));
    }

    private sealed record Outcome(int Code, string Text);

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task KernelAddsEachNoticeToItsOwnResultOnce(bool streamed)
    {
        using var handler = new ConsoleHandler(WarnAboutPackages);
        using var http = new HttpClient(handler);
        await using var gate = new GateClient(Options, http);
        var model = new ScriptedChat(
            [Call("1", "npm i lodash", "shell_run"), Call("2", "ls", "shell_run"), Call("3", "npm i lodash minimist", "shell_run"),
                Call("4", "npm i lodash", "shell_typed"), Call("5", "ls", "shell_typed"), Call("6", "build", "shell_nested")],
            [new TextContent("done")]);
        var builder = Kernel.CreateBuilder().AddGodelGate(gate);
        builder.Services.AddSingleton(model.AsBuilder().UseKernelFunctionInvocation().Build());
        var kernel = builder.Build();
        kernel.Plugins.AddFromFunctions("shell", [
            kernel.CreateFunctionFromMethod((string command) => "ran " + command, "run"),
            kernel.CreateFunctionFromMethod((string command) => new Outcome(0, "<" + command + ">"), "typed"),
            // Runs a command of its own, whose result only this function reads.
            kernel.CreateFunctionFromMethod(async (string command, Kernel inner) => {
                await inner.InvokeAsync("shell", "run", new() { ["command"] = "npm i lodash" });
                return "built";
            }, "nested")]);
        var arguments = new KernelArguments(new PromptExecutionSettings { FunctionChoiceBehavior = FunctionChoiceBehavior.Auto() });
        if (streamed) await foreach (var _ in kernel.InvokePromptStreamingAsync("go", arguments)) { }
        else await kernel.InvokePromptAsync("go", arguments);

        var sent = model.Results(1);
        Assert.Equal("ran npm i lodash\n\nCALL NOTICE", sent["1"]?.ToString());
        Assert.Equal("ran ls", sent["2"]?.ToString());
        Assert.Equal("ran npm i lodash minimist\n\nCALL NOTICE\n\nRESULT NOTICE", sent["3"]?.ToString());
        Assert.Equal("{\"Code\":0,\"Text\":\"<npm i lodash>\"}\n\nCALL NOTICE", sent["4"]?.ToString());
        Assert.IsType<Outcome>(sent["5"]);
        Assert.Equal("built", sent["6"]?.ToString());

        // A function the application invokes keeps its own type.
        Assert.Equal(0, (await kernel.InvokeAsync<Outcome>("shell", "typed", new() { ["command"] = "npm i lodash" }))!.Code);
        Assert.Equal("ran npm i lodash", await kernel.InvokeAsync<string>("shell", "run", new() { ["command"] = "npm i lodash" }));
        Assert.All(handler.Requests, request => Assert.Null(request["tool_input"]));
    }

    [Fact]
    public async Task KernelShowsAListOfWordsAsAList()
    {
        using var handler = new ConsoleHandler();
        using var http = new HttpClient(handler);
        await using var gate = new GateClient(Options, http);
        var kernel = Kernel.CreateBuilder().AddGodelGate(gate).Build();
        kernel.Plugins.AddFromFunctions("shell", [kernel.CreateFunctionFromMethod((string[] command) => command.Length, "run")]);
        // The application's own list, one a model wrote as the Kernel passes it on, and text that only looks like a list.
        foreach (var command in new object[] { new[] { "npm", "i", "lodash" }, "[\"npm\", \"i\", \"lodash\"]" })
            Assert.Equal(3, await kernel.InvokeAsync<int>("shell", "run", new() { ["command"] = command }));
        kernel.Plugins.AddFromFunctions("files", [kernel.CreateFunctionFromMethod((string path, string content) => { }, "write")]);
        await kernel.InvokeAsync("files", "write", new() { ["path"] = "Cargo.toml", ["content"] = "[package]" });
        Assert.Equal(["{\"command\":[\"npm\",\"i\",\"lodash\"]}", "{\"command\":[\"npm\",\"i\",\"lodash\"]}", "{\"path\":\"Cargo.toml\",\"content\":\"[package]\"}"],
            handler.Payloads("mcp_tool").Select(payload => payload["input_summary"]!.ToJsonString()));
    }
}
