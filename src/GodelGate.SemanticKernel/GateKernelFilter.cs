using System.Reflection;
using System.Runtime.CompilerServices;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using Microsoft.Extensions.AI;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.SemanticKernel;
using Microsoft.SemanticKernel.ChatCompletion;
using Microsoft.SemanticKernel.Services;
using Microsoft.SemanticKernel.TextGeneration;
using FunctionInvocationContext = Microsoft.SemanticKernel.FunctionInvocationContext;

namespace GodelGate.SemanticKernel;

/// <summary>
/// Scans prompts, plugin calls and answers that pass through a Kernel. A block throws
/// GateBlockedException, so the model or plugin is not called. Calling IChatCompletionService directly
/// bypasses Kernel filters: wrap that service's IChatClient with GodelGate.AI instead.
/// </summary>
public sealed class GateKernelFilter(GateClient gate, string framework = "semantic-kernel")
    : IPromptRenderFilter, IFunctionInvocationFilter, IAutoFunctionInvocationFilter
{
    // What Gate tells the agent about the function a model called, while the Kernel runs that function.
    private readonly AsyncLocal<List<string>?> _notices = new();

    private ScanOptions Metadata => new() { Framework = framework, Enforce = gate.Options.Mode == ScanMode.Sync };

    public async Task OnPromptRenderAsync(PromptRenderContext context, Func<PromptRenderContext, Task> next)
    {
        // The prompt exists only after rendering: render first, then scan what will be sent.
        await next(context);
        if (!string.IsNullOrEmpty(context.RenderedPrompt))
            await gate.ScanPromptAsync(context.RenderedPrompt,
                Metadata with { Model = CalledModel(context.Kernel, context.Function, context.Arguments) }, context.CancellationToken);
    }

    /// <summary>The Kernel calls this for the functions a model calls, around their invocation: the one place where a result
    /// is known to go to the model, and not to application code that expects the function's own type.</summary>
    public async Task OnAutoFunctionInvocationAsync(AutoFunctionInvocationContext context, Func<AutoFunctionInvocationContext, Task> next)
    {
        var notices = _notices.Value = [];
        await next(context);
        // The model reads an image as an image: there is no text to add to.
        if (notices.Count == 0 || context.Result.GetValue<object>() is ImageContent) return;
        context.Result = new FunctionResult(context.Result,
            string.Join("\n\n", notices.Distinct().Prepend(ModelText(context.Result)).Where(part => part.Length > 0)));
    }

    /// <summary>A result as the text the Kernel gives the model.</summary>
    private static string ModelText(FunctionResult result) => result.GetValue<object>() switch {
        null => "",
        string or ChatMessageContent => result.ToString(),
        var value => JsonSerializer.Serialize(value, ModelJson) };

    private static readonly JsonSerializerOptions ModelJson = new() { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping };

    /// <summary>A prompt function is the model call itself; only plugin functions are tool calls.</summary>
    private static bool IsPrompt(FunctionInvocationContext context) => string.IsNullOrEmpty(context.Function.PluginName);

    public async Task OnFunctionInvocationAsync(FunctionInvocationContext context, Func<FunctionInvocationContext, Task> next)
    {
        var isPrompt = IsPrompt(context);
        var arguments = context.Arguments.ToDictionary(x => x.Key, x => Argument(x.Value));
        // Functions this one calls itself return to it, not to the model.
        var notices = _notices.Value;
        _notices.Value = null;
        if (!isPrompt)
            Keep(await gate.ScanToolCallAsync(context.Function.Name, arguments, Metadata, context.CancellationToken), notices);
        await next(context);
        if (context.IsStreaming && ScannedStream(context, arguments) is { } stream)
        {
            context.Result = new FunctionResult(context.Result, stream);
            return;
        }
        var output = context.Result.ValueType is null ? null : context.Result.ToString();
        Keep(await ScanOutputAsync(context, arguments, output, isPrompt ? AnswerModel(context) : null, context.CancellationToken), notices);
    }

    private static void Keep(Decision? decision, List<string>? notices)
    {
        if (decision is { Verdict: "warn", AgentNotice: { } notice }) notices?.Add(notice);
    }

    /// <summary>An argument as its text. A list of texts, such as the words of a command, stays a list; the Kernel passes
    /// on one that a model wrote as its JSON text.</summary>
    private static object? Argument(object? value)
    {
        if (value is ICollection<string>) return value;
        var text = value?.ToString();
        if (text?.StartsWith('[') != true) return text;
        try { return JsonSerializer.Deserialize<string[]>(text); }
        catch (JsonException) { return text; }
    }

    private async Task<Decision?> ScanOutputAsync(FunctionInvocationContext context, Dictionary<string, object?> arguments, string? output,
        string? model, CancellationToken ct)
    {
        if (string.IsNullOrEmpty(output)) return null;
        return IsPrompt(context) ? await gate.ScanResponseAsync(output, Metadata with { Model = model }, ct)
            : await gate.ScanToolResultAsync(context.Function.Name, output, Metadata with { ToolInput = arguments }, ct);
    }

    /// <summary>A streamed call returns before the function runs: its result is the stream, with no text yet. The Kernel
    /// reads that stream as the chunk type its caller asked for, known only at run time, so the scanned one keeps it.</summary>
    private object? ScannedStream(FunctionInvocationContext context, Dictionary<string, object?> arguments)
    {
        var stream = context.Result.GetValue<object>();
        var chunk = stream?.GetType().GetInterfaces()
            .FirstOrDefault(type => type.IsGenericType && type.GetGenericTypeDefinition() == typeof(IAsyncEnumerable<>))?.GetGenericArguments();
        return chunk is null ? null : ScanStream.MakeGenericMethod(chunk).Invoke(this, [stream, context, arguments, context.CancellationToken]);
    }

    private static readonly MethodInfo ScanStream =
        typeof(GateKernelFilter).GetMethod(nameof(ScanStreamAsync), BindingFlags.Instance | BindingFlags.NonPublic)!;

    /// <summary>Chunks reach the caller as they arrive, so a verdict on the whole text stops what follows
    /// but cannot recall them.</summary>
    private async IAsyncEnumerable<T> ScanStreamAsync<T>(IAsyncEnumerable<T> stream, FunctionInvocationContext context,
        Dictionary<string, object?> arguments, [EnumeratorCancellation] CancellationToken ct)
    {
        var isPrompt = IsPrompt(context);
        var output = new StringBuilder();
        string? model = null;
        await foreach (var chunk in stream.WithCancellation(ct))
        {
            output.Append(ChunkText(chunk, isPrompt));
            // A first chunk without text, such as Azure OpenAI's, may name an empty model.
            if (string.IsNullOrEmpty(model))
                model = chunk switch { StreamingKernelContent content => content.ModelId, ChatResponseUpdate update => update.ModelId, _ => null };
            yield return chunk;
        }
        if (isPrompt && string.IsNullOrEmpty(model)) model = CalledModel(context.Kernel, context.Function, context.Arguments);
        await ScanOutputAsync(context, arguments, output.ToString(), model, ct);
    }

    /// <summary>A model's bytes are its text encoded; a plugin's may be any file. A type that does not print its content,
    /// such as a provider's own chunk, prints its name: that is not what was answered.</summary>
    private static string? ChunkText(object? chunk, bool isPrompt) => chunk switch {
        byte[] bytes when isPrompt => Encoding.UTF8.GetString(bytes),
        IEnumerable<AIContent> contents => string.Concat(contents.OfType<Microsoft.Extensions.AI.TextContent>()),
        _ => chunk?.ToString() is { } text && text != chunk.GetType().ToString() ? text : null };

    /// <summary>The model a prompt function calls: that of the service the Kernel picks for it. An application's own
    /// selector may count or rotate its calls, so it is not asked again; the answer names the model then.</summary>
    private static string? CalledModel(Kernel kernel, KernelFunction function, KernelArguments arguments)
    {
        if (kernel.Services.GetService<IAIServiceSelector>() is not null) return null;
        IAIService? service = null;
        PromptExecutionSettings? settings = null;
        if (kernel.ServiceSelector.TrySelectAIService<IChatCompletionService>(kernel, function, arguments, out var chat, out settings)) service = chat;
        else if (kernel.ServiceSelector.TrySelectAIService<ITextGenerationService>(kernel, function, arguments, out var text, out settings)) service = text;
        if (service is not null) return service.GetModelId() ?? settings?.ModelId;
        // The Kernel's choice between several IChatClients is not public: name the model only when they share one.
        var models = kernel.GetAllServices<IChatClient>().Select(client => client.GetService<ChatClientMetadata>()?.DefaultModelId).Distinct().ToList();
        return models.Count == 1 ? models[0] : null;
    }

    private static string? AnswerModel(FunctionInvocationContext context) => context.Result.GetValue<object>() switch {
        KernelContent content => content.ModelId ?? CalledModel(context.Kernel, context.Function, context.Arguments),
        ChatResponse response => response.ModelId ?? CalledModel(context.Kernel, context.Function, context.Arguments),
        _ => null };
}

public static class GateKernelExtensions
{
    public static IKernelBuilder AddGodelGate(this IKernelBuilder builder, GateClient gate, string framework = "semantic-kernel")
    {
        var filter = new GateKernelFilter(gate, framework);
        builder.Services.AddSingleton<IPromptRenderFilter>(filter);
        builder.Services.AddSingleton<IFunctionInvocationFilter>(filter);
        builder.Services.AddSingleton<IAutoFunctionInvocationFilter>(filter);
        return builder;
    }
}
