using Shared.Enums;
using Shared.Models;

namespace Shared.Services;

/// <summary>
/// Executes real local security, Signalling HTTP/TLS, STUN UDP, and TURN configuration diagnostics.
/// </summary>
public sealed class NetworkDiagnosticsService : IDiagnosticsService
{
    private readonly IDeviceIdentityStore _identityStore;
    private readonly ITrustedDeviceStore _trustedDeviceStore;
    private readonly SignallingAuthClient _authClient;
    private readonly Func<ConnectivitySettings> _getSettings;

    public NetworkDiagnosticsService(
        IDeviceIdentityStore identityStore,
        ITrustedDeviceStore trustedDeviceStore,
        SignallingAuthClient authClient,
        Func<ConnectivitySettings> getSettings)
    {
        _identityStore = identityStore;
        _trustedDeviceStore = trustedDeviceStore;
        _authClient = authClient;
        _getSettings = getSettings;
    }

    public async Task<IReadOnlyList<DiagnosticCheckItem>> RunChecksAsync(CancellationToken cancellationToken = default)
    {
        var checks = new List<DiagnosticCheckItem>();
        var settings = _getSettings();

        try
        {
            var identity = await _identityStore.GetOrCreateIdentityAsync(cancellationToken).ConfigureAwait(false);
            checks.Add(new DiagnosticCheckItem(
                "Permanent DPAPI Device Identity",
                "Security",
                DiagnosticCheckStatus.Passed,
                $"Initialized ({identity.ShortThumbprint})"));
        }
        catch (Exception ex)
        {
            checks.Add(new DiagnosticCheckItem(
                "Permanent DPAPI Device Identity",
                "Security",
                DiagnosticCheckStatus.Warning,
                $"Identity store error: {ex.Message}"));
        }

        try
        {
            var devices = await _trustedDeviceStore.GetTrustedDevicesAsync(cancellationToken).ConfigureAwait(false);
            checks.Add(new DiagnosticCheckItem(
                "Trusted Device Store",
                "Security",
                DiagnosticCheckStatus.Passed,
                $"{devices.Count} device record(s) persisted locally."));
        }
        catch (Exception ex)
        {
            checks.Add(new DiagnosticCheckItem(
                "Trusted Device Store",
                "Security",
                DiagnosticCheckStatus.Warning,
                $"Trust store error: {ex.Message}"));
        }

        var health = await _authClient.CheckServerHealthAsync(settings.SignallingServerUrl, cancellationToken).ConfigureAwait(false);
        checks.Add(new DiagnosticCheckItem(
            "Signalling & TLS Reachability",
            "Network",
            health.IsAvailable ? DiagnosticCheckStatus.Passed : DiagnosticCheckStatus.Warning,
            health.Message));

        var primaryStun = settings.StunServers.FirstOrDefault();
        if (string.IsNullOrWhiteSpace(primaryStun))
        {
            checks.Add(new DiagnosticCheckItem(
                "STUN NAT Discovery",
                "WebRTC ICE",
                DiagnosticCheckStatus.NotConfigured,
                "No STUN server configured."));
        }
        else
        {
            var stunResult = await StunProbeClient.ProbeAsync(primaryStun, TimeSpan.FromMilliseconds(2500), cancellationToken).ConfigureAwait(false);
            checks.Add(new DiagnosticCheckItem(
                $"STUN Probe ({primaryStun})",
                "WebRTC ICE",
                stunResult.IsReachable ? DiagnosticCheckStatus.Passed : DiagnosticCheckStatus.Warning,
                stunResult.Message));
        }

        if (string.IsNullOrWhiteSpace(settings.TurnServerUrl))
        {
            checks.Add(new DiagnosticCheckItem(
                "TURN Relay Fallback",
                "WebRTC ICE",
                DiagnosticCheckStatus.NotConfigured,
                "Optional TURN relay not configured (symmetric NAT/strict firewalls may require TURN)."));
        }
        else
        {
            checks.Add(new DiagnosticCheckItem(
                "TURN Relay Configuration",
                "WebRTC ICE",
                DiagnosticCheckStatus.Passed,
                $"Configured: {settings.TurnServerUrl} (DPAPI-protected credentials)"));
        }

        return checks;
    }
}
