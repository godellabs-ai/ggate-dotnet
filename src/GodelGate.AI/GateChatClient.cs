using System.Collections.Concurrent;
using System.Runtime.CompilerServices;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.AI;

namespace GodelGate.AI;

/// <summary>
/// Scans every model call of an IChatClient: the frameworks built on Microsoft.Extensions.AI (Microsoft
/// Agent Framework among them) reach the model through one. Put it inside function invocation so it sees
/// each step: <c>builder.UseFunctionInvocation().UseGodelGate(gate)</c>.
/// </summary>
public sealed class GateChatClient(IChatClient inner, GateClient gate, string framework = "microsoft-extensions-ai", string? provider = null)
    : DelegatingChatClient(inner)
{
    // What Gate tells the agent, kept with the call until its result comes and then with the result, because a history is
    // resent on every call. A provider that keeps the conversation itself is sent the results without their calls, so
    // those calls' notices are also kept by conversation and call id.
    private readonly ConditionalWeakTable<AIContent, string> _notices = new();
    private readonly ConcurrentDictionary<(string Conversation, string CallId), string> _storedCallNotices = new();
    private const int MaxStoredCallNotices = 1_000;

    public override async Task<ChatResponse> GetResponseAsync(IEnumerable<ChatMessage> messages, ChatOptions? options = null, CancellationToken cancellationToken = default)
    {
        var history = messages as IList<ChatMessage> ?? messages.ToList();
        var scan = Metadata(options);
        await ScanTurnAsync(history, options, scan, cancellationToken);
        var response = await base.GetResponseAsync(WithNotices(history), options, cancellationToken);
        await ScanToolCallsAsync(response.Messages.SelectMany(m => m.Contents), response.ConversationId, scan, cancellationToken);
        if (response.Text.Length > 0)
            await gate.ScanResponseAsync(response.Text, scan with { Model = AnswerModel(response.ModelId, options) }, cancellationToken);
        return response;
    }

    /// <summary>Chunks reach the caller as they arrive, so a verdict on the whole answer stops what follows
    /// but cannot recall them. Tool calls are still scanned before they run.</summary>
    public override async IAsyncEnumerable<ChatResponseUpdate> GetStreamingResponseAsync(IEnumerable<ChatMessage> messages,
        ChatOptions? options = null, [EnumeratorCancellation] CancellationToken cancellationToken = default)
    {
        var history = messages as IList<ChatMessage> ?? messages.ToList();
        var scan = Metadata(options);
        await ScanTurnAsync(history, options, scan, cancellationToken);
        var answer = new StringBuilder();
        string? model = null, conversation = null;
        await foreach (var update in base.GetStreamingResponseAsync(WithNotices(history), options, cancellationToken))
        {
            answer.Append(update.Text);
            // A first chunk without text, such as Azure OpenAI's, may name an empty model.
            if (string.IsNullOrEmpty(model)) model = update.ModelId;
            conversation = update.ConversationId ?? conversation;
            await ScanToolCallsAsync(update.Contents, conversation, scan, cancellationToken);
            yield return update;
        }
        if (answer.Length > 0) await gate.ScanResponseAsync(answer.ToString(), scan with { Model = AnswerModel(model, options) }, cancellationToken);
    }

    private ScanOptions Metadata(ChatOptions? options) => new() {
        Framework = framework, Provider = provider, Model = options?.ModelId, SessionId = options?.ConversationId,
        ConversationId = options?.ConversationId, Enforce = gate.Options.Mode == ScanMode.Sync };

    /// <summary>The model a call goes to: the one it names, else the one its client was created for.</summary>
    private string? CalledModel(ChatOptions? options) =>
        options?.ModelId ?? InnerClient.GetService<ChatClientMetadata>()?.DefaultModelId;

    /// <summary>The model an answer names, else the one the call went to.</summary>
    private string? AnswerModel(string? named, ChatOptions? options) => string.IsNullOrEmpty(named) ? CalledModel(options) : named;

    /// <summary>Scan what this call adds to the conversation. A chat history is resent on every call: only
    /// its newest user message is this turn's prompt, or the tool results of a later step.</summary>
    private async Task ScanTurnAsync(IList<ChatMessage> history, ChatOptions? options, ScanOptions scan, CancellationToken ct)
    {
        var last = history.LastOrDefault(m => m.Role != ChatRole.System);
        if (last is null) return;
        if (last.Role == ChatRole.Tool)
        {
            // A result names only its call; the tool's name and arguments are on that call, earlier in the history.
            var calls = new Dictionary<string, FunctionCallContent>();
            foreach (var call in history.SelectMany(m => m.Contents).OfType<FunctionCallContent>())
                if (!string.IsNullOrEmpty(call.CallId)) calls[call.CallId] = call;
            // The results of parallel calls may come as one message each.
            var results = history.Where(m => m.Role != ChatRole.System).Reverse().TakeWhile(m => m.Role == ChatRole.Tool).Reverse();
            foreach (var result in results.SelectMany(m => m.Contents).OfType<FunctionResultContent>())
            {
                var call = calls.GetValueOrDefault(result.CallId);
                var decision = await gate.ScanToolResultAsync(call?.Name ?? result.CallId, result.Result?.ToString() ?? "",
                    scan with { CallId = result.CallId, ToolInput = call?.Arguments }, ct);
                string? callNotice = null;
                if (call is not null) _notices.TryGetValue(call, out callNotice);
                else if (options?.ConversationId is { } conversation) _storedCallNotices.TryRemove((conversation, result.CallId), out callNotice);
                if (callNotice is not null) Keep(result, callNotice);
                if (decision is { Verdict: "warn", AgentNotice: { } notice }) Keep(result, notice);
            }
        }
        else if (last.Role == ChatRole.User)
        {
            var attachments = Attachments(last).ToList();
            if (last.Text.Length > 0 || attachments.Count > 0)
                await gate.ScanPromptAsync(last.Text, scan with { Model = CalledModel(options), Attachments = attachments }, ct);
        }
    }

    private async Task ScanToolCallsAsync(IEnumerable<AIContent> contents, string? conversation, ScanOptions scan, CancellationToken ct)
    {
        foreach (var call in contents.OfType<FunctionCallContent>())
        {
            var decision = await gate.ScanToolCallAsync(call.Name, call.Arguments, scan with { CallId = call.CallId }, ct);
            if (decision is not { Verdict: "warn", AgentNotice: { } notice }) continue;
            Keep(call, notice);
            if (conversation is null || string.IsNullOrEmpty(call.CallId)) continue;
            // Bounded: past the cap, start over rather than grow with calls that never get a result.
            if (_storedCallNotices.Count >= MaxStoredCallNotices) _storedCallNotices.Clear();
            _storedCallNotices[(conversation, call.CallId)] = notice;
        }
    }

    /// <summary>Keep a notice with a call or result, once: the application may send the same history again.</summary>
    private void Keep(AIContent content, string notice)
    {
        if (!_notices.TryGetValue(content, out var kept)) _notices.AddOrUpdate(content, notice);
        else if (!kept.Contains(notice)) _notices.AddOrUpdate(content, $"{kept}\n\n{notice}");
    }

    /// <summary>The history as the model reads it, with Gate's notices added to the tool results they are about. The
    /// application's own messages are not changed.</summary>
    private IEnumerable<ChatMessage> WithNotices(IList<ChatMessage> history)
    {
        bool HasNotice(AIContent content) => content is FunctionResultContent && _notices.TryGetValue(content, out _);
        if (!history.Any(message => message.Contents.Any(HasNotice))) return history;
        return history.Select(message => {
            if (!message.Contents.Any(HasNotice)) return message;
            var copy = message.Clone();
            copy.RawRepresentation = null; // Providers prefer it to the contents.
            copy.Contents = message.Contents.Select(content => content is FunctionResultContent result && _notices.TryGetValue(result, out var notice)
                ? new FunctionResultContent(result.CallId, WithNotice(result.Result, notice)) { Exception = result.Exception, AdditionalProperties = result.AdditionalProperties }
                : content).ToList();
            return copy;
        }).ToList();
    }

    /// <summary>A result with a notice added as text. Contents, such as an image, stay contents; providers send any other
    /// value as its JSON.</summary>
    private static object WithNotice(object? result, string notice) => result switch {
        null or "" => notice,
        string or JsonElement { ValueKind: JsonValueKind.String } => $"{result}\n\n{notice}",
        AIContent content => new List<AIContent> { content, new TextContent(notice) },
        IEnumerable<AIContent> contents => contents.Append(new TextContent(notice)).ToList(),
        _ => $"{JsonSerializer.Serialize(result, AIJsonUtilities.DefaultOptions)}\n\n{notice}" };

    private IEnumerable<Attachment> Attachments(ChatMessage message)
    {
        var (capture, max) = (gate.Options.CaptureFileText, gate.Options.MaxFileBytes);
        foreach (var content in message.Contents)
        {
            if (content is DataContent data)
                yield return Attachment.FromBytes(data.Data.Span, data.MediaType, data.Name, capture, max, "paste");
            else if (content is UriContent uri)
                yield return new Attachment { Id = uri.Uri.ToString(), Filename = Path.GetFileName(uri.Uri.LocalPath),
                    MimeType = uri.MediaType, Source = "file_ref" };
        }
    }
}

public static class GateChatClientExtensions
{
    public static ChatClientBuilder UseGodelGate(this ChatClientBuilder builder, GateClient gate,
        string framework = "microsoft-extensions-ai", string? provider = null) =>
        builder.Use(inner => new GateChatClient(inner, gate, framework, provider));
}
