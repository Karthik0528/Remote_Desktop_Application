using System.Net.Http.Json;
using System.Text.Json;
using Shared.Models;
using Shared.Security;

namespace Shared.Services;

public sealed record ApiCallResult<T>(bool IsSuccess, string Message, T? Data = default, int StatusCode = 0);

/// <summary>
/// Authenticated HTTP client for cryptographic device registration, challenge-response auth,
/// single-use pairing code verification, explicit Host approval, and device revocation.
/// </summary>
public sealed class SignallingAuthClient
{
    private static readonly JsonSerializerOptions JsonOptions = new() { PropertyNameCaseInsensitive = true };
    private HttpClient _httpClient;
    private readonly bool _ownsHttpClient;
    private readonly IDeviceIdentityStore _identityStore;
    private string? _configuredPinnedThumbprint;

    public SignallingAuthClient(IDeviceIdentityStore identityStore, HttpClient? httpClient = null, string? pinnedCertThumbprint = null)
    {
        _identityStore = identityStore;
        _configuredPinnedThumbprint = pinnedCertThumbprint;
        _ownsHttpClient = httpClient is null;
        _httpClient = httpClient ?? TlsValidationHttpClientFactory.Create(pinnedCertThumbprint);
    }

    public void ConfigureTlsPin(string? pinnedCertThumbprint)
    {
        if (!_ownsHttpClient)
        {
            return;
        }

        var normalizedNew = TlsValidationHttpClientFactory.NormalizeThumbprint(pinnedCertThumbprint);
        var normalizedCurrent = TlsValidationHttpClientFactory.NormalizeThumbprint(_configuredPinnedThumbprint);
        if (string.Equals(normalizedNew, normalizedCurrent, StringComparison.Ordinal))
        {
            return;
        }

        _configuredPinnedThumbprint = pinnedCertThumbprint;
        var oldClient = _httpClient;
        _httpClient = TlsValidationHttpClientFactory.Create(pinnedCertThumbprint);
        oldClient.Dispose();
    }

    public async Task<ServerHealthStatus> CheckServerHealthAsync(string baseUrl, CancellationToken cancellationToken = default)
    {
        var sw = System.Diagnostics.Stopwatch.StartNew();
        try
        {
            var url = BuildUrl(baseUrl, "/health");
            var isHttps = url.StartsWith("https://", StringComparison.OrdinalIgnoreCase);
            using var response = await _httpClient.GetAsync(url, cancellationToken).ConfigureAwait(false);
            sw.Stop();

            if (!response.IsSuccessStatusCode)
            {
                var err = await ReadErrorMessageAsync(response, cancellationToken).ConfigureAwait(false);
                return new ServerHealthStatus(false, (int)sw.ElapsedMilliseconds, err, isHttps);
            }

            return new ServerHealthStatus(
                true,
                (int)sw.ElapsedMilliseconds,
                isHttps
                    ? $"Online via validated HTTPS ({sw.ElapsedMilliseconds} ms)"
                    : $"Online via localhost HTTP ({sw.ElapsedMilliseconds} ms)",
                isHttps);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or UriFormatException or InvalidOperationException)
        {
            sw.Stop();
            var isHttps = baseUrl?.Trim().StartsWith("https://", StringComparison.OrdinalIgnoreCase) ?? false;
            return new ServerHealthStatus(false, null, FormatNetworkError(baseUrl ?? string.Empty, ex), isHttps);
        }
    }

    public async Task<ApiCallResult<DeviceRegistrationResult>> RegisterDeviceAsync(
        string baseUrl,
        CancellationToken cancellationToken = default)
    {
        try
        {
            var identity = await _identityStore.GetOrCreateIdentityAsync(cancellationToken).ConfigureAwait(false);
            var challengeResult = await RequestChallengeAsync(baseUrl, identity.DeviceId, "register", cancellationToken).ConfigureAwait(false);
            if (!challengeResult.IsSuccess || challengeResult.Data is null)
            {
                return new ApiCallResult<DeviceRegistrationResult>(false, challengeResult.Message, StatusCode: challengeResult.StatusCode);
            }

            var ch = challengeResult.Data;
            var payload = AuthCryptoHelper.BuildChallengePayload(ch.ChallengeId, ch.NonceBase64, ch.Purpose, identity.DeviceId, ch.IssuedAtUtc);
            var signature = await _identityStore.SignPayloadAsync(payload, cancellationToken).ConfigureAwait(false);

            var req = new DeviceRegistrationRequest(
                identity.DeviceId,
                identity.DisplayName,
                identity.Platform,
                identity.PublicKeySpkiBase64,
                ch.ChallengeId,
                Convert.ToBase64String(signature));

            return await PostAsync<DeviceRegistrationRequest, DeviceRegistrationResult>(
                BuildUrl(baseUrl, "/api/devices/register"),
                req,
                cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or UriFormatException or InvalidOperationException)
        {
            return new ApiCallResult<DeviceRegistrationResult>(false, FormatNetworkError(baseUrl, ex));
        }
    }

    public async Task<ApiCallResult<string>> OpenHostSessionAsync(
        string baseUrl,
        string sessionId,
        string? pairingCode = null,
        DateTimeOffset? pairingExpiresAtUtc = null,
        CancellationToken cancellationToken = default)
    {
        try
        {
            var identity = await _identityStore.GetOrCreateIdentityAsync(cancellationToken).ConfigureAwait(false);
            var now = DateTimeOffset.UtcNow;
            var formattedSession = SessionIdHelper.Format(sessionId);
            var payload = AuthCryptoHelper.BuildSessionCommandPayload("open-session", formattedSession, identity.DeviceId, now);
            var sig = await _identityStore.SignPayloadAsync(payload, cancellationToken).ConfigureAwait(false);

            var req = new OpenHostSessionRequest(
                formattedSession,
                identity.DeviceId,
                pairingCode,
                pairingExpiresAtUtc,
                now,
                Convert.ToBase64String(sig));

            var resp = await PostAsync<OpenHostSessionRequest, MessageEnvelope>(
                BuildUrl(baseUrl, "/api/sessions/open"),
                req,
                cancellationToken).ConfigureAwait(false);

            return new ApiCallResult<string>(resp.IsSuccess, resp.Data?.Message ?? resp.Message, resp.Data?.SessionId, resp.StatusCode);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or UriFormatException or InvalidOperationException)
        {
            return new ApiCallResult<string>(false, FormatNetworkError(baseUrl, ex));
        }
    }

    public async Task<ApiCallResult<string>> PublishPairingCodeAsync(
        string baseUrl,
        string sessionId,
        string? pairingCode,
        DateTimeOffset? expiresAtUtc,
        CancellationToken cancellationToken = default)
    {
        try
        {
            var identity = await _identityStore.GetOrCreateIdentityAsync(cancellationToken).ConfigureAwait(false);
            var now = DateTimeOffset.UtcNow;
            var formattedSession = SessionIdHelper.Format(sessionId);
            var payload = AuthCryptoHelper.BuildSessionCommandPayload("publish-pairing", formattedSession, identity.DeviceId, now);
            var sig = await _identityStore.SignPayloadAsync(payload, cancellationToken).ConfigureAwait(false);

            var req = new PublishPairingCodeRequest(
                formattedSession,
                identity.DeviceId,
                pairingCode,
                expiresAtUtc,
                now,
                Convert.ToBase64String(sig));

            var resp = await PostAsync<PublishPairingCodeRequest, MessageEnvelope>(
                BuildUrl(baseUrl, "/api/pairing/publish"),
                req,
                cancellationToken).ConfigureAwait(false);

            return new ApiCallResult<string>(resp.IsSuccess, resp.Data?.Message ?? resp.Message, StatusCode: resp.StatusCode);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or UriFormatException or InvalidOperationException)
        {
            return new ApiCallResult<string>(false, FormatNetworkError(baseUrl, ex));
        }
    }

    public async Task<ApiCallResult<ControllerRequestStatusDto>> RequestSessionAccessAsync(
        string baseUrl,
        string sessionId,
        string? pairingCode,
        bool requestRemoteControl,
        CancellationToken cancellationToken = default)
    {
        try
        {
            var identity = await _identityStore.GetOrCreateIdentityAsync(cancellationToken).ConfigureAwait(false);
            var purpose = string.IsNullOrWhiteSpace(pairingCode) ? "connect" : "pair";
            var challengeResult = await RequestChallengeAsync(baseUrl, identity.DeviceId, purpose, cancellationToken).ConfigureAwait(false);
            if (!challengeResult.IsSuccess || challengeResult.Data is null)
            {
                return new ApiCallResult<ControllerRequestStatusDto>(false, challengeResult.Message, StatusCode: challengeResult.StatusCode);
            }

            var ch = challengeResult.Data;
            var payload = AuthCryptoHelper.BuildChallengePayload(ch.ChallengeId, ch.NonceBase64, ch.Purpose, identity.DeviceId, ch.IssuedAtUtc);
            var sig = await _identityStore.SignPayloadAsync(payload, cancellationToken).ConfigureAwait(false);

            var req = new ControllerAccessRequest(
                SessionIdHelper.Format(sessionId),
                identity.DeviceId,
                ch.ChallengeId,
                Convert.ToBase64String(sig),
                string.IsNullOrWhiteSpace(pairingCode) ? null : PairingCodeHelper.Format(pairingCode),
                requestRemoteControl);

            return await PostAsync<ControllerAccessRequest, ControllerRequestStatusDto>(
                BuildUrl(baseUrl, "/api/sessions/request"),
                req,
                cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or UriFormatException or InvalidOperationException)
        {
            return new ApiCallResult<ControllerRequestStatusDto>(false, FormatNetworkError(baseUrl, ex));
        }
    }

    public async Task<ApiCallResult<IReadOnlyList<PendingHostApprovalDto>>> PollPendingApprovalsAsync(
        string baseUrl,
        string sessionId,
        CancellationToken cancellationToken = default)
    {
        try
        {
            var identity = await _identityStore.GetOrCreateIdentityAsync(cancellationToken).ConfigureAwait(false);
            var now = DateTimeOffset.UtcNow;
            var formattedSession = SessionIdHelper.Format(sessionId);
            var payload = AuthCryptoHelper.BuildSessionCommandPayload("poll-requests", formattedSession, identity.DeviceId, now);
            var sig = Convert.ToBase64String(await _identityStore.SignPayloadAsync(payload, cancellationToken).ConfigureAwait(false));

            var url = BuildUrl(
                baseUrl,
                $"/api/sessions/{Uri.EscapeDataString(formattedSession)}/pending?hostDeviceId={Uri.EscapeDataString(identity.DeviceId)}&timestampTicks={now.UtcTicks}&signatureBase64={Uri.EscapeDataString(sig)}");

            using var response = await _httpClient.GetAsync(url, cancellationToken).ConfigureAwait(false);
            if (!response.IsSuccessStatusCode)
            {
                var err = await ReadErrorMessageAsync(response, cancellationToken).ConfigureAwait(false);
                return new ApiCallResult<IReadOnlyList<PendingHostApprovalDto>>(false, err, StatusCode: (int)response.StatusCode);
            }

            var list = await response.Content.ReadFromJsonAsync<IReadOnlyList<PendingHostApprovalDto>>(JsonOptions, cancellationToken).ConfigureAwait(false)
                       ?? Array.Empty<PendingHostApprovalDto>();
            return new ApiCallResult<IReadOnlyList<PendingHostApprovalDto>>(true, "OK", list, (int)response.StatusCode);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or UriFormatException or InvalidOperationException)
        {
            return new ApiCallResult<IReadOnlyList<PendingHostApprovalDto>>(false, FormatNetworkError(baseUrl, ex));
        }
    }

    public async Task<ApiCallResult<ControllerRequestStatusDto>> RespondToRequestAsync(
        string baseUrl,
        string sessionId,
        string requestId,
        bool approve,
        bool allowRemoteControl,
        bool persistTrustedDevice,
        CancellationToken cancellationToken = default)
    {
        try
        {
            var identity = await _identityStore.GetOrCreateIdentityAsync(cancellationToken).ConfigureAwait(false);
            var now = DateTimeOffset.UtcNow;
            var formattedSession = SessionIdHelper.Format(sessionId);
            var payload = AuthCryptoHelper.BuildSessionCommandPayload($"respond:{requestId}:{approve}", formattedSession, identity.DeviceId, now);
            var sig = await _identityStore.SignPayloadAsync(payload, cancellationToken).ConfigureAwait(false);

            var req = new HostApprovalDecisionRequest(
                formattedSession,
                identity.DeviceId,
                requestId,
                approve,
                allowRemoteControl,
                persistTrustedDevice,
                now,
                Convert.ToBase64String(sig));

            return await PostAsync<HostApprovalDecisionRequest, ControllerRequestStatusDto>(
                BuildUrl(baseUrl, "/api/sessions/respond"),
                req,
                cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or UriFormatException or InvalidOperationException)
        {
            return new ApiCallResult<ControllerRequestStatusDto>(false, FormatNetworkError(baseUrl, ex));
        }
    }

    public Task<ApiCallResult<string>> RevokeDeviceAsync(string baseUrl, string sessionId, string targetDeviceId, CancellationToken cancellationToken = default) =>
        SendHostControlAsync(baseUrl, sessionId, targetDeviceId, "revoke-device", "/api/devices/revoke", cancellationToken);

    public Task<ApiCallResult<string>> RevokeControlAsync(string baseUrl, string sessionId, CancellationToken cancellationToken = default) =>
        SendHostControlAsync(baseUrl, sessionId, null, "revoke-control", "/api/sessions/revoke-control", cancellationToken);

    public Task<ApiCallResult<string>> TerminateSessionAsync(string baseUrl, string sessionId, CancellationToken cancellationToken = default) =>
        SendHostControlAsync(baseUrl, sessionId, null, "terminate-session", "/api/sessions/terminate", cancellationToken);

    public async Task<ApiCallResult<ControllerRequestStatusDto>> GetRequestStatusAsync(
        string baseUrl,
        string sessionId,
        string requestId,
        CancellationToken cancellationToken = default)
    {
        try
        {
            var identity = await _identityStore.GetOrCreateIdentityAsync(cancellationToken).ConfigureAwait(false);
            var now = DateTimeOffset.UtcNow;
            var formattedSession = SessionIdHelper.Format(sessionId);
            var payload = AuthCryptoHelper.BuildSessionCommandPayload("poll-status", formattedSession, identity.DeviceId, now);
            var sig = Convert.ToBase64String(await _identityStore.SignPayloadAsync(payload, cancellationToken).ConfigureAwait(false));

            var url = BuildUrl(
                baseUrl,
                $"/api/sessions/{Uri.EscapeDataString(formattedSession)}/requests/{Uri.EscapeDataString(requestId)}?controllerDeviceId={Uri.EscapeDataString(identity.DeviceId)}&timestampTicks={now.UtcTicks}&signatureBase64={Uri.EscapeDataString(sig)}");

            using var response = await _httpClient.GetAsync(url, cancellationToken).ConfigureAwait(false);
            if (!response.IsSuccessStatusCode)
            {
                var err = await ReadErrorMessageAsync(response, cancellationToken).ConfigureAwait(false);
                return new ApiCallResult<ControllerRequestStatusDto>(false, err, StatusCode: (int)response.StatusCode);
            }

            var dto = await response.Content.ReadFromJsonAsync<ControllerRequestStatusDto>(JsonOptions, cancellationToken).ConfigureAwait(false);
            return new ApiCallResult<ControllerRequestStatusDto>(dto is not null, dto?.Message ?? "Empty server response.", dto, (int)response.StatusCode);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or UriFormatException or InvalidOperationException)
        {
            return new ApiCallResult<ControllerRequestStatusDto>(false, FormatNetworkError(baseUrl, ex));
        }
    }

    public async Task<ApiCallResult<DevicePresenceDto>> SendHeartbeatAsync(
        string baseUrl,
        bool inSession,
        CancellationToken cancellationToken = default)
    {
        try
        {
            var identity = await _identityStore.GetOrCreateIdentityAsync(cancellationToken).ConfigureAwait(false);
            var now = DateTimeOffset.UtcNow;
            var payload = AuthCryptoHelper.BuildSessionCommandPayload("heartbeat", "presence", identity.DeviceId, now);
            var sig = await _identityStore.SignPayloadAsync(payload, cancellationToken).ConfigureAwait(false);

            var req = new DeviceHeartbeatRequest(identity.DeviceId, inSession, now, Convert.ToBase64String(sig));
            return await PostAsync<DeviceHeartbeatRequest, DevicePresenceDto>(
                BuildUrl(baseUrl, "/api/devices/heartbeat"),
                req,
                cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or UriFormatException or InvalidOperationException)
        {
            return new ApiCallResult<DevicePresenceDto>(false, FormatNetworkError(baseUrl, ex));
        }
    }

    public async Task<ApiCallResult<IReadOnlyList<DevicePresenceDto>>> QueryDeviceStatusesAsync(
        string baseUrl,
        IEnumerable<string> targetDeviceIds,
        CancellationToken cancellationToken = default)
    {
        try
        {
            var targets = targetDeviceIds.Where(id => !string.IsNullOrWhiteSpace(id)).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            if (targets.Count == 0)
            {
                return new ApiCallResult<IReadOnlyList<DevicePresenceDto>>(true, "OK", Array.Empty<DevicePresenceDto>(), 200);
            }

            var identity = await _identityStore.GetOrCreateIdentityAsync(cancellationToken).ConfigureAwait(false);
            var now = DateTimeOffset.UtcNow;
            var payload = AuthCryptoHelper.BuildSessionCommandPayload("query-statuses", "presence", identity.DeviceId, now);
            var sig = await _identityStore.SignPayloadAsync(payload, cancellationToken).ConfigureAwait(false);

            var req = new DeviceStatusQueryRequest(identity.DeviceId, targets, now, Convert.ToBase64String(sig));
            return await PostAsync<DeviceStatusQueryRequest, IReadOnlyList<DevicePresenceDto>>(
                BuildUrl(baseUrl, "/api/devices/statuses"),
                req,
                cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or UriFormatException or InvalidOperationException)
        {
            return new ApiCallResult<IReadOnlyList<DevicePresenceDto>>(false, FormatNetworkError(baseUrl, ex));
        }
    }

    public async Task<ApiCallResult<WebRtcSignalEnvelope>> SendWebRtcSignalAsync(
        string baseUrl,
        string sessionId,
        string targetDeviceId,
        string signalType,
        string signalPayload,
        CancellationToken cancellationToken = default)
    {
        try
        {
            var identity = await _identityStore.GetOrCreateIdentityAsync(cancellationToken).ConfigureAwait(false);
            var now = DateTimeOffset.UtcNow;
            var formattedSession = SessionIdHelper.Format(sessionId);
            var commandPayload = AuthCryptoHelper.BuildSessionCommandPayload($"signal:{signalType}:{targetDeviceId}", formattedSession, identity.DeviceId, now);
            var sig = await _identityStore.SignPayloadAsync(commandPayload, cancellationToken).ConfigureAwait(false);

            var req = new WebRtcSignalRequest(
                formattedSession,
                identity.DeviceId,
                targetDeviceId,
                signalType,
                signalPayload,
                now,
                Convert.ToBase64String(sig));

            return await PostAsync<WebRtcSignalRequest, WebRtcSignalEnvelope>(
                BuildUrl(baseUrl, "/api/sessions/signal"),
                req,
                cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or UriFormatException or InvalidOperationException)
        {
            return new ApiCallResult<WebRtcSignalEnvelope>(false, FormatNetworkError(baseUrl, ex));
        }
    }

    public async Task<ApiCallResult<IReadOnlyList<WebRtcSignalEnvelope>>> PollWebRtcSignalsAsync(
        string baseUrl,
        string sessionId,
        long afterSequenceId,
        CancellationToken cancellationToken = default)
    {
        try
        {
            var identity = await _identityStore.GetOrCreateIdentityAsync(cancellationToken).ConfigureAwait(false);
            var now = DateTimeOffset.UtcNow;
            var formattedSession = SessionIdHelper.Format(sessionId);
            var commandPayload = AuthCryptoHelper.BuildSessionCommandPayload("poll-signals", formattedSession, identity.DeviceId, now);
            var sig = Convert.ToBase64String(await _identityStore.SignPayloadAsync(commandPayload, cancellationToken).ConfigureAwait(false));

            var url = BuildUrl(
                baseUrl,
                $"/api/sessions/{Uri.EscapeDataString(formattedSession)}/signals?deviceId={Uri.EscapeDataString(identity.DeviceId)}&afterSequenceId={afterSequenceId}&timestampTicks={now.UtcTicks}&signatureBase64={Uri.EscapeDataString(sig)}");

            using var response = await _httpClient.GetAsync(url, cancellationToken).ConfigureAwait(false);
            if (!response.IsSuccessStatusCode)
            {
                var err = await ReadErrorMessageAsync(response, cancellationToken).ConfigureAwait(false);
                return new ApiCallResult<IReadOnlyList<WebRtcSignalEnvelope>>(false, err, StatusCode: (int)response.StatusCode);
            }

            var list = await response.Content.ReadFromJsonAsync<IReadOnlyList<WebRtcSignalEnvelope>>(JsonOptions, cancellationToken).ConfigureAwait(false)
                       ?? Array.Empty<WebRtcSignalEnvelope>();
            return new ApiCallResult<IReadOnlyList<WebRtcSignalEnvelope>>(true, "OK", list, (int)response.StatusCode);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or UriFormatException or InvalidOperationException)
        {
            return new ApiCallResult<IReadOnlyList<WebRtcSignalEnvelope>>(false, FormatNetworkError(baseUrl, ex));
        }
    }

    public async Task<ApiCallResult<ControllerRequestStatusDto>> RequestOrReleaseSimulatedControlAsync(
        string baseUrl,
        string sessionId,
        bool requestControl,
        CancellationToken cancellationToken = default)
    {
        try
        {
            var identity = await _identityStore.GetOrCreateIdentityAsync(cancellationToken).ConfigureAwait(false);
            var now = DateTimeOffset.UtcNow;
            var formattedSession = SessionIdHelper.Format(sessionId);
            var payload = AuthCryptoHelper.BuildSessionCommandPayload($"control-perm:{requestControl}", formattedSession, identity.DeviceId, now);
            var sig = await _identityStore.SignPayloadAsync(payload, cancellationToken).ConfigureAwait(false);

            var req = new ControllerControlPermissionRequest(formattedSession, identity.DeviceId, requestControl, now, Convert.ToBase64String(sig));
            return await PostAsync<ControllerControlPermissionRequest, ControllerRequestStatusDto>(
                BuildUrl(baseUrl, "/api/sessions/control-request"),
                req,
                cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or UriFormatException or InvalidOperationException)
        {
            return new ApiCallResult<ControllerRequestStatusDto>(false, FormatNetworkError(baseUrl, ex));
        }
    }

    public async Task<ApiCallResult<PendingControlPermissionDto?>> PollPendingControlRequestAsync(
        string baseUrl,
        string sessionId,
        CancellationToken cancellationToken = default)
    {
        try
        {
            var identity = await _identityStore.GetOrCreateIdentityAsync(cancellationToken).ConfigureAwait(false);
            var now = DateTimeOffset.UtcNow;
            var formattedSession = SessionIdHelper.Format(sessionId);
            var payload = AuthCryptoHelper.BuildSessionCommandPayload("poll-control", formattedSession, identity.DeviceId, now);
            var sig = Convert.ToBase64String(await _identityStore.SignPayloadAsync(payload, cancellationToken).ConfigureAwait(false));

            var url = BuildUrl(
                baseUrl,
                $"/api/sessions/{Uri.EscapeDataString(formattedSession)}/control-pending?hostDeviceId={Uri.EscapeDataString(identity.DeviceId)}&timestampTicks={now.UtcTicks}&signatureBase64={Uri.EscapeDataString(sig)}");

            using var response = await _httpClient.GetAsync(url, cancellationToken).ConfigureAwait(false);
            if (!response.IsSuccessStatusCode)
            {
                var err = await ReadErrorMessageAsync(response, cancellationToken).ConfigureAwait(false);
                return new ApiCallResult<PendingControlPermissionDto?>(false, err, StatusCode: (int)response.StatusCode);
            }

            if (response.Content.Headers.ContentLength == 0)
            {
                return new ApiCallResult<PendingControlPermissionDto?>(true, "OK", null, (int)response.StatusCode);
            }

            var text = await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
            if (string.IsNullOrWhiteSpace(text) || string.Equals(text.Trim(), "null", StringComparison.OrdinalIgnoreCase))
            {
                return new ApiCallResult<PendingControlPermissionDto?>(true, "OK", null, (int)response.StatusCode);
            }

            var dto = JsonSerializer.Deserialize<PendingControlPermissionDto>(text, JsonOptions);
            return new ApiCallResult<PendingControlPermissionDto?>(true, "OK", dto, (int)response.StatusCode);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or UriFormatException or InvalidOperationException)
        {
            return new ApiCallResult<PendingControlPermissionDto?>(false, FormatNetworkError(baseUrl, ex));
        }
    }

    public async Task<ApiCallResult<ControllerRequestStatusDto>> DecideSimulatedControlAsync(
        string baseUrl,
        string sessionId,
        string controllerDeviceId,
        bool grantControl,
        CancellationToken cancellationToken = default)
    {
        try
        {
            var identity = await _identityStore.GetOrCreateIdentityAsync(cancellationToken).ConfigureAwait(false);
            var now = DateTimeOffset.UtcNow;
            var formattedSession = SessionIdHelper.Format(sessionId);
            var payload = AuthCryptoHelper.BuildSessionCommandPayload($"decide-control:{controllerDeviceId}:{grantControl}", formattedSession, identity.DeviceId, now);
            var sig = await _identityStore.SignPayloadAsync(payload, cancellationToken).ConfigureAwait(false);

            var req = new HostControlPermissionDecision(formattedSession, identity.DeviceId, controllerDeviceId, grantControl, now, Convert.ToBase64String(sig));
            return await PostAsync<HostControlPermissionDecision, ControllerRequestStatusDto>(
                BuildUrl(baseUrl, "/api/sessions/control-decision"),
                req,
                cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or UriFormatException or InvalidOperationException)
        {
            return new ApiCallResult<ControllerRequestStatusDto>(false, FormatNetworkError(baseUrl, ex));
        }
    }

    private async Task<ApiCallResult<string>> SendHostControlAsync(
        string baseUrl,
        string sessionId,
        string? targetDeviceId,
        string action,
        string path,
        CancellationToken cancellationToken)
    {
        try
        {
            var identity = await _identityStore.GetOrCreateIdentityAsync(cancellationToken).ConfigureAwait(false);
            var now = DateTimeOffset.UtcNow;
            var normalizedScope = SessionIdHelper.IsValid(sessionId) ? SessionIdHelper.Format(sessionId) : "global";
            var payload = AuthCryptoHelper.BuildSessionCommandPayload(action, normalizedScope, identity.DeviceId, now);
            var sig = await _identityStore.SignPayloadAsync(payload, cancellationToken).ConfigureAwait(false);

            var req = new HostSessionControlRequest(normalizedScope, identity.DeviceId, targetDeviceId, now, Convert.ToBase64String(sig));
            var resp = await PostAsync<HostSessionControlRequest, MessageEnvelope>(BuildUrl(baseUrl, path), req, cancellationToken).ConfigureAwait(false);
            return new ApiCallResult<string>(resp.IsSuccess, resp.Data?.Message ?? resp.Message, StatusCode: resp.StatusCode);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or UriFormatException or InvalidOperationException)
        {
            return new ApiCallResult<string>(false, FormatNetworkError(baseUrl, ex));
        }
    }

    private async Task<ApiCallResult<AuthChallengeResponse>> RequestChallengeAsync(
        string baseUrl,
        string deviceId,
        string purpose,
        CancellationToken cancellationToken)
    {
        var req = new AuthChallengeRequest(deviceId, purpose);
        return await PostAsync<AuthChallengeRequest, AuthChallengeResponse>(
            BuildUrl(baseUrl, "/api/auth/challenge"),
            req,
            cancellationToken).ConfigureAwait(false);
    }

    private async Task<ApiCallResult<TResponse>> PostAsync<TRequest, TResponse>(
        string url,
        TRequest payload,
        CancellationToken cancellationToken)
    {
        using var response = await _httpClient.PostAsJsonAsync(url, payload, cancellationToken).ConfigureAwait(false);
        if (!response.IsSuccessStatusCode)
        {
            var err = await ReadErrorMessageAsync(response, cancellationToken).ConfigureAwait(false);
            return new ApiCallResult<TResponse>(false, err, StatusCode: (int)response.StatusCode);
        }

        var data = await response.Content.ReadFromJsonAsync<TResponse>(JsonOptions, cancellationToken).ConfigureAwait(false);
        return data is not null
            ? new ApiCallResult<TResponse>(true, "OK", data, (int)response.StatusCode)
            : new ApiCallResult<TResponse>(false, "Server returned an empty response.", StatusCode: (int)response.StatusCode);
    }

    private static async Task<string> ReadErrorMessageAsync(HttpResponseMessage response, CancellationToken cancellationToken)
    {
        try
        {
            var envelope = await response.Content.ReadFromJsonAsync<MessageEnvelope>(JsonOptions, cancellationToken).ConfigureAwait(false);
            if (!string.IsNullOrWhiteSpace(envelope?.Message))
            {
                return envelope.Message;
            }
        }
        catch
        {
            // Fall through to HTTP reason phrase.
        }

        return $"Authentication/signalling request failed (HTTP {(int)response.StatusCode} {response.ReasonPhrase}).";
    }

    private static string BuildUrl(string baseUrl, string relativePath)
    {
        var raw = string.IsNullOrWhiteSpace(baseUrl) ? "http://localhost:5241" : baseUrl.Trim().TrimEnd('/');
        if (!Uri.TryCreate(raw, UriKind.Absolute, out var uri) ||
            (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps))
        {
            throw new UriFormatException($"Invalid Signalling URL '{raw}'.");
        }

        if (uri.Scheme != Uri.UriSchemeHttps && !uri.IsLoopback)
        {
            throw new InvalidOperationException(
                "HTTPS is required for non-local Signalling endpoints to protect pairing codes and device credentials.");
        }

        return $"{raw}{relativePath}";
    }

    private static string FormatNetworkError(string baseUrl, Exception ex)
    {
        var target = string.IsNullOrWhiteSpace(baseUrl) ? "http://localhost:5241" : baseUrl.Trim();
        return ex switch
        {
            InvalidOperationException => ex.Message,
            UriFormatException => $"Invalid Signalling URL '{target}'.",
            TaskCanceledException => $"Timed out connecting to Signalling server at {target}.",
            _ => $"Cannot reach Signalling server at {target}: {ex.Message}"
        };
    }

    private sealed record MessageEnvelope(string? SessionId, string? Message);
}
