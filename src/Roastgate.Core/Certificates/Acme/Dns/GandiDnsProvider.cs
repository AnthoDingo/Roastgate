using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;

namespace Roastgate.Core.Certificates.Acme.Dns;

/// <summary>
/// Gandi LiveDNS (API v5) with a personal access token allowed to manage the domain's DNS records. Gandi stores a TXT
/// name as one set of values: both challenges of a wildcard and its apex share it, so values are added and removed.
/// </summary>
public sealed class GandiDnsProvider(HttpClient http, string token) : IDnsProvider
{
    private const string Api = "https://api.gandi.net/v5/livedns/domains";

    public string Name => "Gandi";

    public async Task<string> CreateTxtAsync(string recordName, string value, CancellationToken cancellationToken)
    {
        string zone = await FindZoneAsync(recordName, cancellationToken);
        string url = RecordUrl(zone, recordName);
        List<string> values = await GetValuesAsync(url, cancellationToken);

        values.Add(Quote(value));
        await PutValuesAsync(url, values, cancellationToken);

        return zone;
    }

    public async Task DeleteTxtAsync(string recordName, string value, string handle, CancellationToken cancellationToken)
    {
        string url = RecordUrl(handle, recordName);
        List<string> values = await GetValuesAsync(url, cancellationToken);

        values.Remove(Quote(value));

        if (values.Count > 0)
        {
            await PutValuesAsync(url, values, cancellationToken);
            return;
        }

        using HttpRequestMessage request = Create(HttpMethod.Delete, url);
        using HttpResponseMessage response = await http.SendAsync(request, cancellationToken);
    }

    private static string RecordUrl(string zone, string recordName)
    {
        string relative = DnsZones.Relative(recordName, zone);

        return $"{Api}/{zone}/records/{(relative.Length == 0 ? "@" : relative)}/TXT";
    }

    private static string Quote(string value)
    {
        return "\"" + value + "\"";
    }

    private async Task<string> FindZoneAsync(string recordName, CancellationToken cancellationToken)
    {
        foreach (string candidate in DnsZones.Candidates(recordName))
        {
            using HttpRequestMessage request = Create(HttpMethod.Get, $"{Api}/{candidate}");
            using HttpResponseMessage response = await http.SendAsync(request, cancellationToken);

            if (response.IsSuccessStatusCode)
            {
                return candidate;
            }
        }

        throw new DnsProviderException($"No Gandi LiveDNS domain this token can see holds {recordName}.", zoneNotFound: true);
    }

    private async Task<List<string>> GetValuesAsync(string url, CancellationToken cancellationToken)
    {
        using HttpRequestMessage request = Create(HttpMethod.Get, url);
        using HttpResponseMessage response = await http.SendAsync(request, cancellationToken);

        if (response.StatusCode == HttpStatusCode.NotFound)
        {
            return [];
        }

        await EnsureAsync(response, cancellationToken);
        using JsonDocument document = JsonDocument.Parse(await response.Content.ReadAsStringAsync(cancellationToken));

        return document.RootElement.GetProperty("rrset_values").EnumerateArray()
            .Select((JsonElement item) => item.GetString()!)
            .ToList();
    }

    private async Task PutValuesAsync(string url, List<string> values, CancellationToken cancellationToken)
    {
        using HttpRequestMessage request = Create(HttpMethod.Put, url);
        request.Content = JsonContent.Create(new { rrset_values = values, rrset_ttl = 300 });

        using HttpResponseMessage response = await http.SendAsync(request, cancellationToken);
        await EnsureAsync(response, cancellationToken);
    }

    private HttpRequestMessage Create(HttpMethod method, string url)
    {
        HttpRequestMessage request = new(method, url);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);

        return request;
    }

    private static async Task EnsureAsync(HttpResponseMessage response, CancellationToken cancellationToken)
    {
        if (!response.IsSuccessStatusCode)
        {
            throw new DnsProviderException(
                $"Gandi refused the request ({(int)response.StatusCode}): {await response.Content.ReadAsStringAsync(cancellationToken)}"
            );
        }
    }
}
