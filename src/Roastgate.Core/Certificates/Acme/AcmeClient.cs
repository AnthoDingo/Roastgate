using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Roastgate.Core.Certificates.Acme;

/// <summary>
/// Minimal ACME client (RFC 8555), without dependency: account, order, HTTP-01 challenge, finalization and download.
/// Every request is a signed POST (JWS ES256, P-256 account key) carrying a single-use nonce; a refused nonce
/// (badNonce, expected by the protocol) is retried with the fresh nonce the response carries.
/// Ported from OnyxFilter (same author, AGPL-3.0).
/// </summary>
public sealed class AcmeClient
{
    private const int MaxBadNonceRetries = 5;
    private const string JoseContentType = "application/jose+json";
    private const string BadNonceType = "urn:ietf:params:acme:error:badNonce";

    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web);

    private readonly HttpClient _httpClient;
    private readonly string _directoryUrl;
    private readonly ECDsa _accountKey;
    private readonly Dictionary<string, string> _jwk;
    private readonly string _jwkThumbprint;

    private AcmeDirectoryDocument? _directory;
    private string? _nonce;

    public AcmeClient(HttpClient httpClient, string directoryUrl, ECDsa accountKey, string? accountUrl)
    {
        _httpClient = httpClient;
        _directoryUrl = directoryUrl;
        _accountKey = accountKey;
        AccountUrl = accountUrl;

        ECParameters parameters = accountKey.ExportParameters(includePrivateParameters: false);

        if (
            parameters.Curve.Oid.Value != ECCurve.NamedCurves.nistP256.Oid.Value
            || parameters.Q.X is null
            || parameters.Q.Y is null
        )
        {
            throw new ArgumentException("The ACME account key must be an ECDSA P-256 key.", nameof(accountKey));
        }

        string x = Base64Url(parameters.Q.X);
        string y = Base64Url(parameters.Q.Y);
        _jwk = new Dictionary<string, string> { ["crv"] = "P-256", ["kty"] = "EC", ["x"] = x, ["y"] = y };

        // RFC 7638 thumbprint: required members, in lexicographic order, without whitespace.
        string canonicalJwk = "{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"" + x + "\",\"y\":\"" + y + "\"}";
        _jwkThumbprint = Base64Url(SHA256.HashData(Encoding.UTF8.GetBytes(canonicalJwk)));
    }

    /// <summary>The account URL (kid), known after <see cref="RegisterAccountAsync"/> or given to the constructor.</summary>
    public string? AccountUrl { get; private set; }

    /// <summary>The TXT value of the DNS-01 challenge: base64url(SHA-256(key authorization)).</summary>
    public string GetDnsTxtValue(string token)
    {
        return Base64Url(SHA256.HashData(Encoding.ASCII.GetBytes(GetKeyAuthorization(token))));
    }

    /// <summary>What to serve at http://domain/.well-known/acme-challenge/token for the HTTP-01 challenge.</summary>
    public string GetKeyAuthorization(string token)
    {
        return token + "." + _jwkThumbprint;
    }

    /// <summary>Creates the account, or finds the one of this key (the server then answers 200 with the same URL).</summary>
    public async Task<string> RegisterAccountAsync(string? email, CancellationToken cancellationToken)
    {
        AcmeDirectoryDocument directory = await GetDirectoryAsync(cancellationToken);
        Dictionary<string, object> payload = new() { ["termsOfServiceAgreed"] = true };

        if (!string.IsNullOrWhiteSpace(email))
        {
            payload["contact"] = new[] { "mailto:" + email.Trim() };
        }

        using HttpResponseMessage response = await PostAsync(
            Require(directory.NewAccount, "newAccount"),
            payload,
            useJwk: true,
            accept: null,
            cancellationToken
        );

        AccountUrl = response.Headers.Location?.OriginalString
                     ?? throw new AcmeException("The ACME server did not return the account URL.");

        return AccountUrl;
    }

    public async Task<AcmeOrder> CreateOrderAsync(IReadOnlyList<string> domains, CancellationToken cancellationToken)
    {
        AcmeDirectoryDocument directory = await GetDirectoryAsync(cancellationToken);
        object payload = new
        {
            identifiers = domains.Select((string domain) => new { type = "dns", value = domain }).ToArray(),
        };

        using HttpResponseMessage response = await PostAsync(
            Require(directory.NewOrder, "newOrder"),
            payload,
            useJwk: false,
            accept: null,
            cancellationToken
        );

        string orderUrl = response.Headers.Location?.OriginalString
                          ?? throw new AcmeException("The ACME server did not return the order URL.");

        return ToOrder(orderUrl, await ReadJsonAsync<AcmeOrderDocument>(response, cancellationToken));
    }

    public async Task<AcmeOrder> GetOrderAsync(string orderUrl, CancellationToken cancellationToken)
    {
        using HttpResponseMessage response = await PostAsync(orderUrl, null, useJwk: false, accept: null, cancellationToken);

        return ToOrder(orderUrl, await ReadJsonAsync<AcmeOrderDocument>(response, cancellationToken));
    }

    public async Task<AcmeAuthorization> GetAuthorizationAsync(string authorizationUrl, CancellationToken cancellationToken)
    {
        using HttpResponseMessage response = await PostAsync(
            authorizationUrl,
            null,
            useJwk: false,
            accept: null,
            cancellationToken
        );

        AcmeAuthorizationDocument document = await ReadJsonAsync<AcmeAuthorizationDocument>(response, cancellationToken);

        List<AcmeChallenge> challenges = (document.Challenges ?? [])
            .Where((AcmeChallengeDocument challenge) => challenge.Type is not null && challenge.Url is not null)
            .Select((AcmeChallengeDocument challenge) => new AcmeChallenge(
                challenge.Type!,
                challenge.Url!,
                challenge.Token ?? string.Empty,
                challenge.Status ?? string.Empty,
                challenge.Error?.Describe()
            ))
            .ToList();

        return new AcmeAuthorization(
            authorizationUrl,
            document.Identifier?.Value ?? string.Empty,
            document.Status ?? string.Empty,
            challenges,
            document.Error?.Describe(),
            document.Wildcard == true
        );
    }

    /// <summary>Tells the server the challenge answer is in place: it then starts checking it.</summary>
    public async Task AcceptChallengeAsync(string challengeUrl, CancellationToken cancellationToken)
    {
        using HttpResponseMessage response = await PostAsync(
            challengeUrl,
            new Dictionary<string, object>(),
            useJwk: false,
            accept: null,
            cancellationToken
        );
    }

    public async Task<AcmeOrder> FinalizeAsync(
        AcmeOrder order,
        byte[] certificateSigningRequest,
        CancellationToken cancellationToken
    )
    {
        object payload = new { csr = Base64Url(certificateSigningRequest) };

        using HttpResponseMessage response = await PostAsync(
            order.Finalize,
            payload,
            useJwk: false,
            accept: null,
            cancellationToken
        );

        return ToOrder(order.Url, await ReadJsonAsync<AcmeOrderDocument>(response, cancellationToken));
    }

    /// <summary>The full chain in PEM: the certificate, then the intermediates.</summary>
    public async Task<string> DownloadCertificateAsync(string certificateUrl, CancellationToken cancellationToken)
    {
        using HttpResponseMessage response = await PostAsync(
            certificateUrl,
            null,
            useJwk: false,
            accept: "application/pem-certificate-chain",
            cancellationToken
        );

        return await response.Content.ReadAsStringAsync(cancellationToken);
    }

    public static string Base64Url(byte[] data)
    {
        return Convert.ToBase64String(data).TrimEnd('=').Replace('+', '-').Replace('/', '_');
    }

    private async Task<AcmeDirectoryDocument> GetDirectoryAsync(CancellationToken cancellationToken)
    {
        if (_directory is not null)
        {
            return _directory;
        }

        using HttpResponseMessage response = await _httpClient.GetAsync(_directoryUrl, cancellationToken);

        if (!response.IsSuccessStatusCode)
        {
            throw new AcmeException(
                $"The ACME directory cannot be reached ({(int)response.StatusCode}): {_directoryUrl}",
                statusCode: (int)response.StatusCode
            );
        }

        _directory = await ReadJsonAsync<AcmeDirectoryDocument>(response, cancellationToken);

        return _directory;
    }

    private async Task<string> GetNonceAsync(CancellationToken cancellationToken)
    {
        if (_nonce is { } available)
        {
            _nonce = null;
            return available;
        }

        AcmeDirectoryDocument directory = await GetDirectoryAsync(cancellationToken);
        using HttpRequestMessage request = new(HttpMethod.Head, Require(directory.NewNonce, "newNonce"));
        using HttpResponseMessage response = await _httpClient.SendAsync(request, cancellationToken);

        if (
            !response.Headers.TryGetValues("Replay-Nonce", out IEnumerable<string>? values)
            || values.FirstOrDefault() is not { } fresh
        )
        {
            throw new AcmeException("The ACME server did not provide a nonce.", statusCode: (int)response.StatusCode);
        }

        return fresh;
    }

    private async Task<HttpResponseMessage> PostAsync(
        string url,
        object? payload,
        bool useJwk,
        string? accept,
        CancellationToken cancellationToken
    )
    {
        for (int attempt = 0;; attempt++)
        {
            string requestNonce = await GetNonceAsync(cancellationToken);
            HttpResponseMessage response;

            using (HttpRequestMessage request = new(HttpMethod.Post, url))
            {
                // The exact Content-Type, without charset: some servers (Boulder) refuse any variant.
                request.Content = new ByteArrayContent(Encoding.UTF8.GetBytes(BuildJws(url, payload, requestNonce, useJwk)));
                request.Content.Headers.ContentType = new MediaTypeHeaderValue(JoseContentType);

                if (accept is not null)
                {
                    request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue(accept));
                }

                response = await _httpClient.SendAsync(request, cancellationToken);
            }

            if (response.Headers.TryGetValues("Replay-Nonce", out IEnumerable<string>? values))
            {
                _nonce = values.FirstOrDefault();
            }

            if (response.IsSuccessStatusCode)
            {
                return response;
            }

            using (response)
            {
                AcmeProblemDocument? problem = await TryReadProblemAsync(response, cancellationToken);

                if (problem?.Type == BadNonceType && attempt < MaxBadNonceRetries)
                {
                    continue;
                }

                string message = problem?.Describe() ?? $"answer {(int)response.StatusCode} {response.ReasonPhrase}";

                if (response.Headers.RetryAfter is { } retryAfter)
                {
                    DateTimeOffset? retryAt = retryAfter.Date
                                              ?? (retryAfter.Delta is { } delta ? DateTimeOffset.UtcNow + delta : null);

                    if (retryAt is { } date)
                    {
                        message += $" Try again after {date:yyyy-MM-dd HH:mm} UTC.";
                    }
                }

                throw new AcmeException(message, problem?.Type, (int)response.StatusCode);
            }
        }
    }

    private string BuildJws(string url, object? payload, string requestNonce, bool useJwk)
    {
        Dictionary<string, object> header = new()
        {
            ["alg"] = "ES256",
            ["nonce"] = requestNonce,
            ["url"] = url,
        };

        if (useJwk)
        {
            header["jwk"] = _jwk;
        }
        else
        {
            header["kid"] = AccountUrl ?? throw new InvalidOperationException("The ACME account is not registered.");
        }

        string protectedPart = Base64Url(JsonSerializer.SerializeToUtf8Bytes(header, JsonOptions));

        // An empty payload is a POST-as-GET (reading a resource).
        string payloadPart = payload is null
            ? string.Empty
            : Base64Url(JsonSerializer.SerializeToUtf8Bytes(payload, JsonOptions));

        // ES256: the raw r||s signature (IEEE P1363, .NET's default), as JWS requires.
        byte[] signature = _accountKey.SignData(
            Encoding.ASCII.GetBytes(protectedPart + "." + payloadPart),
            HashAlgorithmName.SHA256
        );

        Dictionary<string, string> jws = new()
        {
            ["protected"] = protectedPart,
            ["payload"] = payloadPart,
            ["signature"] = Base64Url(signature),
        };

        return JsonSerializer.Serialize(jws, JsonOptions);
    }

    private static AcmeOrder ToOrder(string orderUrl, AcmeOrderDocument document)
    {
        return new AcmeOrder(
            orderUrl,
            document.Status ?? string.Empty,
            document.Authorizations ?? [],
            document.Finalize ?? throw new AcmeException("The ACME order has no finalize URL."),
            document.Certificate,
            document.Error?.Describe()
        );
    }

    private static async Task<T> ReadJsonAsync<T>(HttpResponseMessage response, CancellationToken cancellationToken)
        where T : class
    {
        try
        {
            return await response.Content.ReadFromJsonAsync<T>(JsonOptions, cancellationToken)
                   ?? throw new AcmeException("Empty ACME answer.");
        }
        catch (JsonException exception)
        {
            throw new AcmeException($"Unreadable ACME answer: {exception.Message}");
        }
    }

    private static async Task<AcmeProblemDocument?> TryReadProblemAsync(
        HttpResponseMessage response,
        CancellationToken cancellationToken
    )
    {
        try
        {
            return await response.Content.ReadFromJsonAsync<AcmeProblemDocument>(JsonOptions, cancellationToken);
        }
        catch (Exception exception) when (exception is JsonException or NotSupportedException or InvalidOperationException)
        {
            return null;
        }
    }

    private static string Require(string? url, string name)
    {
        return url ?? throw new AcmeException($"The ACME directory does not provide {name}.");
    }
}
