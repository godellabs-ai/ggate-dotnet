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
public sealed class GateKernelFilter(GateClient gate, string framework = "semantic-kernel") : IPromptRenderFilter, IFunctionInvocationFilter
{
    private ScanOptions Metadata => new() { Framework = framework, Enforce = gate.Options.Mode == ScanMode.Sync };

    public async Task OnPromptRenderAsync(PromptRenderContext context, Func<PromptRenderContext, Task> next)
    {
        // The prompt exists only after rendering: render first, then scan what will be sent.
        await next(context);
        if (!string.IsNullOrEmpty(context.RenderedPrompt))
            await gate.ScanPromptAsync(context.RenderedPrompt,
                Metadata with { Model = CalledModel(context.Kernel, context.Function, context.Arguments) }, context.CancellationToken);
    }

    public async Task OnFunctionInvocationAsync(FunctionInvocationContext context, Func<FunctionInvocationContext, Task> next)
    {
        // A prompt function is the model call itself; only plugin functions are tool calls.
        var isPrompt = string.IsNullOrEmpty(context.Function.PluginName);
        var arguments = context.Arguments.ToDictionary(x => x.Key, x => x.Value?.ToString());
        if (!isPrompt)
            await gate.ScanToolCallAsync(context.Function.Name, arguments, Metadata, context.CancellationToken);
        await next(context);
        var output = context.Result.ValueType is null ? null : context.Result.ToString();
        if (string.IsNullOrEmpty(output)) return;
        if (isPrompt) await gate.ScanResponseAsync(output, Metadata with { Model = AnswerModel(context) }, context.CancellationToken);
        else await gate.ScanToolResultAsync(context.Function.Name, output, Metadata with { ToolInput = arguments }, context.CancellationToken);
    }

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
        return builder;
    }
}
