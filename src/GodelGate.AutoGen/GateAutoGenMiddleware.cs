using System.Runtime.CompilerServices;
using System.Text;
using AutoGen.Core;

namespace GodelGate.AutoGen;

/// <summary>
/// Scans each reply of an AutoGen agent: the newest user turn or tool result before the agent runs, and
/// tool calls and the answer before they leave it. A block throws GateBlockedException, so the model or
/// tool is not called. Register it before FunctionCallMiddleware so tool calls are scanned before they run.
/// AutoGen does not tell a middleware which model its agent calls: pass it as <c>model</c>.
/// </summary>
public sealed class GateAutoGenMiddleware(GateClient gate, string framework = "autogen", string? provider = null, string? model = null) : IStreamingMiddleware
{
    // What Gate tells the agent, kept with the call until its result comes and then with the result, because the history is
    // resent on every call. Shared by all middlewares: in a group chat, the agent that reads the result need not be the
    // one that made the call.
    private static readonly ConditionalWeakTable<ToolCall, string> Notices = new();

    public string? Name => "GodelGate";

    private ScanOptions Metadata => new() { Framework = framework, Provider = provider, Enforce = gate.Options.Mode == ScanMode.Sync };

    public async Task<IMessage> InvokeAsync(MiddlewareContext context, IAgent agent, CancellationToken cancellationToken = default)
    {
        await ScanTurnAsync(context.Messages, cancellationToken);
        var reply = await agent.GenerateReplyAsync(WithNotices(context.Messages), context.Options, cancellationToken);
        await ScanToolCallsAsync(reply, cancellationToken);
        var text = AnswerText(reply);
        if (text.Length > 0) await gate.ScanResponseAsync(text, Metadata with { Model = model }, cancellationToken);
        return reply;
    }

    /// <summary>Chunks reach the caller as they arrive, so a verdict on the whole answer stops what follows
    /// but cannot recall them. Tool calls are still scanned before they run.</summary>
    public async IAsyncEnumerable<IMessage> InvokeAsync(MiddlewareContext context, IStreamingAgent agent,
        [EnumeratorCancellation] CancellationToken cancellationToken = default)
    {
        await ScanTurnAsync(context.Messages, cancellationToken);
        var answer = new StringBuilder();
        await foreach (var update in agent.GenerateStreamingReplyAsync(WithNotices(context.Messages), context.Options, cancellationToken))
        {
            if (update is TextMessageUpdate text) answer.Append(text.Content);
            await ScanToolCallsAsync(update, cancellationToken);
            yield return update;
        }
        if (answer.Length > 0) await gate.ScanResponseAsync(answer.ToString(), Metadata with { Model = model }, cancellationToken);
    }

    /// <summary>Scan what this call adds to the conversation. The history is resent on every call: only its
    /// newest user message is this turn's prompt, or the tool results of a later step.</summary>
    private async Task ScanTurnAsync(IEnumerable<IMessage> messages, CancellationToken ct)
    {
        var last = messages.LastOrDefault(message => message.GetRole() != Role.System);
        switch (last)
        {
            case null:
                return;
            case ToolCallResultMessage results:
                await ScanToolResultsAsync(results, messages.OfType<ToolCallMessage>().LastOrDefault(), ct);
                return;
            case ToolCallAggregateMessage aggregate:
                await ScanToolResultsAsync(aggregate.Message2, aggregate.Message1, ct);
                return;
        }
        if (last.GetRole() != Role.User) return;
        var attachments = Attachments(last).ToList();
        var text = PromptText(last);
        if (text.Length > 0 || attachments.Count > 0)
            await gate.ScanPromptAsync(text, Metadata with { Model = model, Attachments = attachments }, ct);
    }

    private async Task ScanToolResultsAsync(ToolCallResultMessage results, ToolCallMessage? calls, CancellationToken ct)
    {
        foreach (var result in results.ToolCalls)
        {
            var decision = await gate.ScanToolResultAsync(result.FunctionName, result.Result ?? "",
                Metadata with { CallId = result.ToolCallId, ToolInput = result.FunctionArguments }, ct);
            // Ids need not be unique, or set at all, so the name and arguments must match as well.
            var call = calls?.ToolCalls.FirstOrDefault(call => call.ToolCallId == result.ToolCallId
                && call.FunctionName == result.FunctionName && call.FunctionArguments == result.FunctionArguments);
            if (call is not null && Notices.TryGetValue(call, out var callNotice)) Keep(result, callNotice);
            if (decision is { Verdict: "warn", AgentNotice: { } notice }) Keep(result, notice);
        }
    }

    /// <summary>Keep a notice with a result, once: the application may send the same result again.</summary>
    private static void Keep(ToolCall result, string notice)
    {
        if (!Notices.TryGetValue(result, out var kept)) Notices.AddOrUpdate(result, notice);
        else if (!kept.Contains(notice)) Notices.AddOrUpdate(result, $"{kept}\n\n{notice}");
    }

    /// <summary>The messages as the model reads them, with Gate's notices added to the tool results they are about. The
    /// application's own messages are not changed.</summary>
    private static IEnumerable<IMessage> WithNotices(IEnumerable<IMessage> messages) => messages.Select(message => message switch {
        ToolCallResultMessage results when HasNotice(results) => WithNotices(results),
        ToolCallAggregateMessage aggregate when HasNotice(aggregate.Message2) =>
            new ToolCallAggregateMessage(aggregate.Message1, WithNotices(aggregate.Message2), aggregate.From),
        _ => message }).ToList();

    private static bool HasNotice(ToolCallResultMessage results) => results.ToolCalls.Any(result => Notices.TryGetValue(result, out _));

    private static ToolCallResultMessage WithNotices(ToolCallResultMessage results) => new(results.ToolCalls.Select(result =>
        Notices.TryGetValue(result, out var notice)
            ? new ToolCall(result.FunctionName, result.FunctionArguments, string.IsNullOrEmpty(result.Result) ? notice : $"{result.Result}\n\n{notice}")
                { ToolCallId = result.ToolCallId }
            : result), results.From);

    private async Task ScanToolCallsAsync(IMessage reply, CancellationToken ct)
    {
        if (reply is not ToolCallMessage calls) return;
        foreach (var call in calls.ToolCalls)
        {
            var decision = await gate.ScanToolCallAsync(call.FunctionName, call.FunctionArguments, Metadata with { CallId = call.ToolCallId }, ct);
            if (decision is { Verdict: "warn", AgentNotice: { } notice }) Keep(call, notice);
        }
    }

    private static string AnswerText(IMessage reply) => reply is TextMessage or MultiModalMessage ? PromptText(reply) : reply.GetContent() ?? "";

    private static string PromptText(IMessage message) => message switch {
        TextMessage text => text.Content,
        MultiModalMessage multi => string.Join("\n", multi.Content.OfType<TextMessage>().Select(part => part.Content)),
        _ => message.GetContent() ?? "" };

    private IEnumerable<Attachment> Attachments(IMessage message)
    {
        var parts = message is MultiModalMessage multi ? multi.Content : [message];
        foreach (var image in parts.OfType<ImageMessage>())
        {
            if (image.Data is { } data)
                yield return Attachment.FromBytes(data.ToArray(), image.Data.MediaType ?? image.MimeType, null,
                    gate.Options.CaptureFileText, gate.Options.MaxFileBytes, "paste");
            else if (image.Url is { Length: > 0 } url)
                yield return new Attachment { Id = url, Filename = Path.GetFileName(new Uri(url).LocalPath), MimeType = image.MimeType, Source = "file_ref" };
        }
    }
}

public static class GateAutoGenExtensions
{
    /// <summary>Scan an agent's replies. Add this before RegisterMiddleware(functionCallMiddleware).</summary>
    public static MiddlewareStreamingAgent<TAgent> RegisterGodelGate<TAgent>(this TAgent agent, GateClient gate,
        string framework = "autogen", string? provider = null, string? model = null) where TAgent : IStreamingAgent =>
        agent.RegisterStreamingMiddleware(new GateAutoGenMiddleware(gate, framework, provider, model));
}
