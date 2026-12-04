using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;

namespace Roastgate.Core.Certificates.Acme.Dns;

/// <summary>Cloudflare API v4, with an API token allowed to edit the zone's DNS (Zone.DNS:Edit).</summary>
public sealed class CloudflareDnsProvider(HttpClient http, string token) : IDnsProvider
{
    private const string Api = "https://api.cloudflare.com/client/v4";

    public string Name => "Cloudflare";

    public async Task<string> CreateTxtAsync(string recordName, string value, CancellationToken cancellationToken)
    {
        string zoneId = await FindZoneAsync(recordName, cancellationToken);

        JsonElement result = await SendAsync(
            HttpMethod.Post,
            $"{Api}/zones/{zoneId}/dns_records",
            new { type = "TXT", name = recordName, content = value, ttl = 120 },
            cancellationToken
        );

        return zoneId + "/" + result.GetProperty("id").GetString();
    }

    public async Task DeleteTxtAsync(string recordName, string value, string handle, CancellationToken cancellationToken)
    {
        await SendAsync(HttpMethod.Delete, $"{Api}/zones/{handle.Replace("/", "/dns_records/")}", null, cancellationToken);
    }

    private async Task<string> FindZoneAsync(string recordName, CancellationToken cancellationToken)
    {
        foreach (string candidate in DnsZones.Candidates(recordName))
        {
            JsonElement zones = await SendAsync(
                HttpMethod.Get,
                $"{Api}/zones?name={Uri.EscapeDataString(candidate)}",
                null,
                cancellationToken
            );

            if (zones.GetArrayLength() > 0)
            {
                return zones[0].GetProperty("id").GetString()!;
            }
        }

        throw new DnsProviderException($"No Cloudflare zone this token can see holds {recordName}.", zoneNotFound: true);
    }

    private async Task<JsonElement> SendAsync(HttpMethod method, string url, object? body, CancellationToken cancellationToken)
    {
        using HttpRequestMessage request = new(method, url);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);

        if (body is not null)
        {
            request.Content = JsonContent.Create(body);
        }

        using HttpResponseMessage response = await http.SendAsync(request, cancellationToken);
        using JsonDocument document = JsonDocument.Parse(await response.Content.ReadAsStringAsync(cancellationToken));

        if (!response.IsSuccessStatusCode || !document.RootElement.GetProperty("success").GetBoolean())
        {
            throw new DnsProviderException($"Cloudflare refused the request ({(int)response.StatusCode}): {document.RootElement.GetProperty("errors")}");
        }

        return document.RootElement.GetProperty("result").Clone();
    }
}
