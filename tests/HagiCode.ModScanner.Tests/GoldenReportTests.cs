using System.Text.Json;
using System.Text.Json.Nodes;
using SuperDucky.Scanner.Analysis;
using SuperDucky.Scanner.Protocol;
using Xunit;

namespace SuperDucky.Scanner.Tests;

/// <summary>
/// Golden reports recorded from the pre-move Scanner (the SuperDucky copy before the move) on committed fixtures.
/// The port must reproduce rule matches, locations, coverage and outcome. Only two things are normalized: the
/// scanner version (the port is 0.1.0; the pre-move build was 1.0.0) and the absolute input folder.
/// They run against the frozen 1.0.0 rule pack: the engine must keep reproducing that pack's reports even as
/// the shipped pack grows, so a newer pack never silently changes what an older pack means.
/// </summary>
public class GoldenReportTests
{
    private const string InputRootPlaceholder = "{{INPUT_ROOT}}";

    [Theory]
    [InlineData("demo")]
    [InlineData("quiet")]
    [InlineData("user-with-dependency")]
    [InlineData("user-undeclared-dependency")]
    [InlineData("missing-target")]
    public void PortedScannerMatchesThePreMoveGoldenReport(string name)
    {
        var baseDir = AppContext.BaseDirectory;
        var input = Fixtures.NewRoot();
        foreach (var dll in Directory.GetFiles(Path.Combine(baseDir, "golden", "fixtures"), "*.dll"))
        {
            File.Copy(dll, Path.Combine(input, Path.GetFileName(dll)));
        }

        var requestNode = JsonNode.Parse(File.ReadAllText(Path.Combine(baseDir, "golden", "requests", name + ".json")))!.AsObject();
        requestNode["inputRoot"] = input;
        var request = requestNode.Deserialize<ScanRequest>(Wire.Options)!;

        var report = ScanEngine.Run(request, Fixtures.LoadLegacyRules(), "0.1.0");
        var actual = Normalize(JsonNode.Parse(JsonSerializer.Serialize(report, Wire.Options)), input);

        var expected = JsonNode.Parse(File.ReadAllText(Path.Combine(baseDir, "golden", "expected", name + ".json")));
        Assert.True(JsonNode.DeepEquals(expected, actual), $"Report for '{name}' differs from the pre-move golden report.\n{actual}");
    }

    private static JsonNode? Normalize(JsonNode? node, string inputRoot)
    {
        switch (node)
        {
            case JsonObject obj:
                obj.Remove("scannerVersion");
                foreach (var key in obj.Select(p => p.Key).ToList())
                {
                    var child = obj[key];
                    obj.Remove(key);
                    obj[key] = Normalize(child, inputRoot);
                }
                return obj;
            case JsonArray array:
                for (var i = 0; i < array.Count; i++)
                {
                    var child = array[i];
                    array.RemoveAt(i);
                    array.Insert(i, Normalize(child, inputRoot));
                }
                return array;
            case JsonValue value when value.TryGetValue<string>(out var text):
                return JsonValue.Create(text.Replace(inputRoot, InputRootPlaceholder));
            default:
                return node;
        }
    }
}
