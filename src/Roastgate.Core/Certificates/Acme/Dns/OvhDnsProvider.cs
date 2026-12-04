using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Roastgate.Core.Certificates.Acme.Dns;

/// <summary>
/// OVHcloud API (signed requests). The consumer key needs GET/POST/DELETE on <c>/domain/zone/*</c>.
/// <paramref name="endpoint"/> is for example https://eu.api.ovh.com/1.0.
/// </summary>
public sealed class OvhDnsProvider(
    HttpClient http,
    string endpoint,
    string applicationKey,
    string applicationSecret,
    string consumerKey
) : IDnsProvider
{
    private readonly string _endpoint = endpoint.TrimEnd('/');
    private long? _timeOffset;

    public string Name => "OVHcloud";

    public async Task<string> CreateTxtAsync(string recordName, string value, CancellationToken cancellationToken)
    {
        string zone = await FindZoneAsync(recordName, cancellationToken);

        string body = JsonSerializer.Serialize(new
        {
            fieldType = "TXT",
            subDomain = DnsZones.Relative(recordName, zone),
            target = value,
            ttl = 60,
        });

        using JsonDocument record = JsonDocument.Parse(
            await SendAsync(HttpMethod.Post, $"/domain/zone/{zone}/record", body, cancellationToken)
        );

        await SendAsync(HttpMethod.Post, $"/domain/zone/{zone}/refresh", string.Empty, cancellationToken);

        return zone + "/" + record.RootElement.GetProperty("id").GetInt64().ToString(CultureInfo.InvariantCulture);
    }

    public async Task DeleteTxtAsync(string recordName, string value, string handle, CancellationToken cancellationToken)
    {
        string zone = handle[..handle.IndexOf('/')];
        string id = handle[(handle.IndexOf('/') + 1)..];

        await SendAsync(HttpMethod.Delete, $"/domain/zone/{zone}/record/{id}", string.Empty, cancellationToken);
        await SendAsync(HttpMethod.Post, $"/domain/zone/{zone}/refresh", string.Empty, cancellationToken);
    }

    private async Task<string> FindZoneAsync(string recordName, CancellationToken cancellationToken)
    {
        using JsonDocument zones = JsonDocument.Parse(await SendAsync(HttpMethod.Get, "/domain/zone", string.Empty, cancellationToken));

        HashSet<string> owned = zones.RootElement.EnumerateArray()
            .Select((JsonElement zone) => zone.GetString()!.ToLowerInvariant())
            .ToHashSet();

        return DnsZones.Candidates(recordName).FirstOrDefault(owned.Contains)
               ?? throw new DnsProviderException($"No OVHcloud zone of this account holds {recordName}.", zoneNotFound: true);
    }

    private async Task<string> SendAsync(HttpMethod method, string path, string body, CancellationToken cancellationToken)
    {
        string url = _endpoint + path;
        long timestamp = DateTimeOffset.UtcNow.ToUnixTimeSeconds() + await GetTimeOffsetAsync(cancellationToken);

        // $1$ + SHA1(secret + consumer key + method + url + body + timestamp), joined with '+'.
        string toSign = string.Join('+', applicationSecret, consumerKey, method.Method, url, body, timestamp);
        string signature = "$1$" + Convert.ToHexStringLower(SHA1.HashData(Encoding.UTF8.GetBytes(toSign)));

        using HttpRequestMessage request = new(method, url);
        request.Headers.Add("X-Ovh-Application", applicationKey);
        request.Headers.Add("X-Ovh-Consumer", consumerKey);
        request.Headers.Add("X-Ovh-Timestamp", timestamp.ToString(CultureInfo.InvariantCulture));
        request.Headers.Add("X-Ovh-Signature", signature);

        if (body.Length > 0)
        {
            request.Content = new StringContent(body, Encoding.UTF8, "application/json");
        }

        using HttpResponseMessage response = await http.SendAsync(request, cancellationToken);
        string text = await response.Content.ReadAsStringAsync(cancellationToken);

        if (!response.IsSuccessStatusCode)
        {
            throw new DnsProviderException($"OVHcloud refused {method} {path} ({(int)response.StatusCode}): {text}");
        }

        return text;
    }

    /// <summary>OVH refuses requests whose timestamp drifts: align on its clock once.</summary>
    private async Task<long> GetTimeOffsetAsync(CancellationToken cancellationToken)
    {
        if (_timeOffset is { } offset)
        {
            return offset;
        }

        string server = await http.GetStringAsync(_endpoint + "/auth/time", cancellationToken);
        _timeOffset = long.Parse(server.Trim(), CultureInfo.InvariantCulture) - DateTimeOffset.UtcNow.ToUnixTimeSeconds();

        return _timeOffset.Value;
    }
}
