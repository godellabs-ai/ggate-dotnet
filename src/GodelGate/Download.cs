using System.Security.Cryptography;
using System.Text.Json.Nodes;

namespace GodelGate;

/// <summary>A downloaded file as the Console's malware scan takes it.</summary>
internal static class Download
{
    /// <summary>How much of the file is sent. Its size and hash are always the whole file's.</summary>
    private const int MaxBytes = 16 * 1024 * 1024;

    internal static async Task<JsonObject> FromPathAsync(string path, CancellationToken ct)
    {
        await using var file = File.OpenRead(path);
        return await FromStreamAsync(file, path, ct);
    }

    internal static async Task<JsonObject> FromStreamAsync(Stream content, string filename, CancellationToken ct)
    {
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        using var start = new MemoryStream();
        var chunk = new byte[81920];
        long size = 0;
        for (int read; (read = await content.ReadAsync(chunk, ct)) > 0; size += read)
        {
            hash.AppendData(chunk, 0, read);
            start.Write(chunk, 0, (int)Math.Min(read, MaxBytes - start.Length));
        }
        return new JsonObject {
            ["filename"] = Path.GetFileName(filename), ["mime_type"] = Attachment.MimeTypes.GetValueOrDefault(Path.GetExtension(filename)),
            ["size"] = size, ["sha256"] = Convert.ToHexString(hash.GetHashAndReset()).ToLowerInvariant(), ["capture"] = "content",
            ["content_base64"] = Convert.ToBase64String(start.GetBuffer(), 0, (int)start.Length), ["truncated"] = size > MaxBytes };
    }
}
