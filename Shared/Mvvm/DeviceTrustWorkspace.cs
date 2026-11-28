using System.Collections.ObjectModel;
using Shared.Diagnostics;
using Shared.Enums;
using Shared.Models;
using Shared.Security;
using Shared.Services;

namespace Shared.Mvvm;

/// <summary>
/// Shared observable workspace state for DPAPI-backed permanent device identity, saved network profiles,
/// saved/trusted device management (rename, revoke, forget, history), server availability monitoring,
/// security audit logs, network diagnostics, and session history.
/// </summary>
public sealed class DeviceTrustWorkspace : ObservableObject, IDisposable
{
    private readonly string _roleName;
    private readonly IDeviceIdentityStore _identityStore;
    private readonly ITrustedDeviceStore _trustedDeviceStore;
    private readonly ISessionHistoryStore _historyStore;
    private readonly ISecurityAuditStore _auditStore;
    private readonly INetworkProfileStore _profileStore;
    private readonly IDiagnosticsService _diagnosticsService;

    private CancellationTokenSource? _monitorCts;
    private DeviceIdentity? _localIdentity;
    private ConnectivitySettings _connectivitySettings = ConnectivitySettings.CreateDefault();
    private NetworkProfile? _selectedProfile;
    private TrustedDevice? _selectedTrustedDevice;
    private string _editingProfileId = string.Empty;
    private string _profileNameInput = "Localhost Development";
    private string _profileValidationMessage = "Profile settings valid.";
    private string _renameDeviceInput = string.Empty;
    private bool _isInitialized;
    private bool _isRegisteredWithSignalling;
    private bool _isSignallingAvailable;
    private bool _isInActiveSession;
    private string _signallingUrl = "http://localhost:5241";
    private string _pinnedServerCertThumbprint = string.Empty;
    private string _stunServersInput = "stun:stun.l.google.com:19302, stun:stun.cloudflare.com:3478";
    private string _turnServerUrl = string.Empty;
    private string _turnUsername = string.Empty;
    private string _turnCredential = string.Empty;
    private string _registrationStatusText = "Not registered";
    private string _serverAvailabilityText = "Checking...";
    private string _lastDiagnosticsRunText = "Not run yet";

    public DeviceTrustWorkspace(
        string roleName,
        IDeviceIdentityStore? identityStore = null,
        ITrustedDeviceStore? trustedDeviceStore = null,
        ISessionHistoryStore? historyStore = null,
        IDiagnosticsService? diagnosticsService = null,
        ISecurityAuditStore? auditStore = null,
        HttpClient? httpClient = null,
        LocalConnectivitySettingsStore? connectivityStore = null,
        INetworkProfileStore? profileStore = null)
    {
        _roleName = string.IsNullOrWhiteSpace(roleName) ? "App" : roleName;
        var roleStorageRoot = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "RemoteDesktop",
            _roleName);

        _identityStore = identityStore ?? new LocalDeviceIdentityStore(roleStorageRoot);
        _trustedDeviceStore = trustedDeviceStore ?? new LocalTrustedDeviceStore(roleStorageRoot);
        _historyStore = historyStore ?? new LocalSessionHistoryStore(roleStorageRoot);
        _auditStore = auditStore ?? new LocalSecurityAuditStore(roleStorageRoot);
        _profileStore = profileStore ?? new LocalNetworkProfileStore(roleStorageRoot);
        _ = connectivityStore; // Retained in signature for test compatibility.
        AuthClient = new SignallingAuthClient(_identityStore, httpClient);
        _diagnosticsService = diagnosticsService ?? new NetworkDiagnosticsService(
            _identityStore,
            _trustedDeviceStore,
            AuthClient,
            () => ConnectivitySettings);

        RunDiagnosticsCommand = new RelayCommand(async () => await RunDiagnosticsAsync());
        RegisterDeviceCommand = new RelayCommand(async () => await RegisterDeviceAsync());
        SaveConnectivitySettingsCommand = new RelayCommand(async () => await SaveActiveProfileAsync());
        NewProfileCommand = new RelayCommand(ExecuteNewProfile);
        SaveProfileCommand = new RelayCommand(async () => await SaveActiveProfileAsync());
        DeleteProfileCommand = new RelayCommand(async () => await DeleteSelectedProfileAsync(), () => SelectedProfile is not null && NetworkProfiles.Count > 1);
        SetDefaultProfileCommand = new RelayCommand(async () => await SetSelectedAsDefaultProfileAsync(), () => SelectedProfile is not null && !SelectedProfile.IsDefault);
        CheckAvailabilityCommand = new RelayCommand(async () => await RefreshAvailabilityAndPresenceAsync());
        RenameDeviceCommand = new RelayCommand(async () => await RenameSelectedDeviceAsync(), () => SelectedTrustedDevice is not null && !string.IsNullOrWhiteSpace(RenameDeviceInput));
        RevokeDeviceCommand = new RelayCommand<TrustedDevice>(async device =>
        {
            if (device is not null)
            {
                await RevokeDeviceAsync(device.DeviceId);
            }
        });
        RemoveDeviceCommand = new RelayCommand<TrustedDevice>(async device =>
        {
            if (device is not null)
            {
                await RemoveDeviceAsync(device.DeviceId);
            }
        });
        ToggleRemoteInputPermissionCommand = new RelayCommand<TrustedDevice>(async device =>
        {
            if (device is not null && device.IsActiveTrust)
            {
                await UpdateDevicePermissionsAsync(device.DeviceId, device.AllowViewScreen, !device.AllowRemoteInput);
            }
        });
        ClearHistoryCommand = new RelayCommand(async () => await ClearHistoryAsync(), () => SessionHistory.Count > 0);
    }

    public SignallingAuthClient AuthClient { get; }
    public IDeviceIdentityStore IdentityStore => _identityStore;

    public ConnectivitySettings ConnectivitySettings
    {
        get => _connectivitySettings;
        private set => SetProperty(ref _connectivitySettings, value);
    }

    public NetworkProfile? SelectedProfile
    {
        get => _selectedProfile;
        set
        {
            if (SetProperty(ref _selectedProfile, value))
            {
                if (value is not null)
                {
                    LoadProfileIntoEditor(value);
                }

                DeleteProfileCommand.RaiseCanExecuteChanged();
                SetDefaultProfileCommand.RaiseCanExecuteChanged();
            }
        }
    }

    public TrustedDevice? SelectedTrustedDevice
    {
        get => _selectedTrustedDevice;
        set
        {
            if (SetProperty(ref _selectedTrustedDevice, value))
            {
                RenameDeviceInput = value?.DeviceName ?? string.Empty;
                RefreshSelectedDeviceHistory();
                RenameDeviceCommand.RaiseCanExecuteChanged();
            }
        }
    }

    public string RenameDeviceInput
    {
        get => _renameDeviceInput;
        set
        {
            if (SetProperty(ref _renameDeviceInput, value))
            {
                RenameDeviceCommand.RaiseCanExecuteChanged();
            }
        }
    }

    public string ProfileNameInput
    {
        get => _profileNameInput;
        set => SetProperty(ref _profileNameInput, value);
    }

    public string ProfileValidationMessage
    {
        get => _profileValidationMessage;
        private set => SetProperty(ref _profileValidationMessage, value);
    }

    public DeviceIdentity? LocalIdentity
    {
        get => _localIdentity;
        private set
        {
            if (SetProperty(ref _localIdentity, value))
            {
                OnPropertyChanged(nameof(DeviceIdDisplay));
                OnPropertyChanged(nameof(ThumbprintDisplay));
                OnPropertyChanged(nameof(IdentityStatusText));
            }
        }
    }

    public bool IsInitialized
    {
        get => _isInitialized;
        private set => SetProperty(ref _isInitialized, value);
    }

    public string SignallingUrl
    {
        get => _signallingUrl;
        set
        {
            if (SetProperty(ref _signallingUrl, value))
            {
                IsRegisteredWithSignalling = false;
                RegistrationStatusText = "Not registered";
            }
        }
    }

    public string PinnedServerCertThumbprint
    {
        get => _pinnedServerCertThumbprint;
        set => SetProperty(ref _pinnedServerCertThumbprint, value);
    }

    public string StunServersInput
    {
        get => _stunServersInput;
        set => SetProperty(ref _stunServersInput, value);
    }

    public string TurnServerUrl
    {
        get => _turnServerUrl;
        set => SetProperty(ref _turnServerUrl, value);
    }

    public string TurnUsername
    {
        get => _turnUsername;
        set => SetProperty(ref _turnUsername, value);
    }

    public string TurnCredential
    {
        get => _turnCredential;
        set => SetProperty(ref _turnCredential, value);
    }

    public bool IsRegisteredWithSignalling
    {
        get => _isRegisteredWithSignalling;
        private set => SetProperty(ref _isRegisteredWithSignalling, value);
    }

    public bool IsSignallingAvailable
    {
        get => _isSignallingAvailable;
        private set => SetProperty(ref _isSignallingAvailable, value);
    }

    public bool IsInActiveSession
    {
        get => _isInActiveSession;
        set => SetProperty(ref _isInActiveSession, value);
    }

    public string RegistrationStatusText
    {
        get => _registrationStatusText;
        private set => SetProperty(ref _registrationStatusText, value);
    }

    public string ServerAvailabilityText
    {
        get => _serverAvailabilityText;
        private set => SetProperty(ref _serverAvailabilityText, value);
    }

    public string DeviceIdDisplay => LocalIdentity?.DeviceId ?? "Initializing...";
    public string ThumbprintDisplay => LocalIdentity?.ShortThumbprint ?? "Pending";
    public string IdentityStatusText => LocalIdentity is not null ? "DPAPI Key Ready" : "Loading";

    public string LastDiagnosticsRunText
    {
        get => _lastDiagnosticsRunText;
        private set => SetProperty(ref _lastDiagnosticsRunText, value);
    }

    public int ActiveTrustedCount => TrustedDevices.Count(d => d.TrustState == DeviceTrustState.Trusted);
    public int RevokedDeviceCount => TrustedDevices.Count(d => d.TrustState == DeviceTrustState.Revoked);
    public int TotalHistoryCount => SessionHistory.Count;

    public ObservableCollection<NetworkProfile> NetworkProfiles { get; } = [];
    public ObservableCollection<TrustedDevice> TrustedDevices { get; } = [];
    public ObservableCollection<SessionHistoryRecord> SessionHistory { get; } = [];
    public ObservableCollection<SessionHistoryRecord> SelectedDeviceHistory { get; } = [];
    public ObservableCollection<DiagnosticCheckItem> DiagnosticChecks { get; } = [];
    public ObservableCollection<SecurityAuditEvent> AuditEvents { get; } = [];

    public RelayCommand RunDiagnosticsCommand { get; }
    public RelayCommand RegisterDeviceCommand { get; }
    public RelayCommand SaveConnectivitySettingsCommand { get; }
    public RelayCommand NewProfileCommand { get; }
    public RelayCommand SaveProfileCommand { get; }
    public RelayCommand DeleteProfileCommand { get; }
    public RelayCommand SetDefaultProfileCommand { get; }
    public RelayCommand CheckAvailabilityCommand { get; }
    public RelayCommand RenameDeviceCommand { get; }
    public RelayCommand<TrustedDevice> RevokeDeviceCommand { get; }
    public RelayCommand<TrustedDevice> RemoveDeviceCommand { get; }
    public RelayCommand<TrustedDevice> ToggleRemoteInputPermissionCommand { get; }
    public RelayCommand ClearHistoryCommand { get; }

    public event Action<string, string>? StatusMessageRaised;
    public event Func<string, Task>? DeviceRevokedOnServerAsync;

    public async Task InitializeAsync(bool startBackgroundMonitor = false, CancellationToken cancellationToken = default)
    {
        try
        {
            LocalIdentity = await _identityStore.GetOrCreateIdentityAsync(cancellationToken);
            await ReloadNetworkProfilesAsync(cancellationToken);
            await ReloadTrustedDevicesAsync(cancellationToken);
            await ReloadHistoryAsync(cancellationToken);
            await ReloadAuditEventsAsync(cancellationToken);
            await RefreshAvailabilityAndPresenceAsync(cancellationToken);
            await RunDiagnosticsAsync(cancellationToken);
            IsInitialized = true;

            if (startBackgroundMonitor)
            {
                StartAvailabilityMonitor();
            }
        }
        catch (Exception ex)
        {
            CrashLogger.LogException(_roleName, ex, "DeviceTrustWorkspace.InitializeAsync");
            StatusMessageRaised?.Invoke("Security", $"Local security store initialization error: {ex.Message}");
        }
    }

    public void BeginInitialize() => _ = InitializeAsync(startBackgroundMonitor: true);

    public async Task ReloadNetworkProfilesAsync(CancellationToken cancellationToken = default)
    {
        var profiles = await _profileStore.GetProfilesAsync(cancellationToken);
        NetworkProfiles.Clear();
        foreach (var p in profiles)
        {
            NetworkProfiles.Add(p);
        }

        var active = NetworkProfiles.FirstOrDefault(p => p.IsDefault) ?? NetworkProfiles.FirstOrDefault();
        if (active is not null)
        {
            SelectedProfile = active;
        }

        DeleteProfileCommand.RaiseCanExecuteChanged();
        SetDefaultProfileCommand.RaiseCanExecuteChanged();
    }

    private void ExecuteNewProfile()
    {
        _editingProfileId = Guid.NewGuid().ToString("N");
        _selectedProfile = null;
        OnPropertyChanged(nameof(SelectedProfile));

        ProfileNameInput = $"Profile {NetworkProfiles.Count + 1}";
        SignallingUrl = "https://signal.example.com";
        PinnedServerCertThumbprint = string.Empty;
        StunServersInput = "stun:stun.l.google.com:19302, stun:stun.cloudflare.com:3478";
        TurnServerUrl = string.Empty;
        TurnUsername = string.Empty;
        TurnCredential = string.Empty;
        ProfileValidationMessage = "Editing new profile — configure settings and click Save Profile.";

        DeleteProfileCommand.RaiseCanExecuteChanged();
        SetDefaultProfileCommand.RaiseCanExecuteChanged();
    }

    public async Task<bool> SaveActiveProfileAsync(CancellationToken cancellationToken = default)
    {
        var stunList = StunServersInput
            .Split([',', ';', '\r', '\n'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .ToList();

        var profileId = !string.IsNullOrWhiteSpace(_editingProfileId)
            ? _editingProfileId
            : (SelectedProfile?.ProfileId ?? Guid.NewGuid().ToString("N"));

        var candidate = new NetworkProfile(
            ProfileId: profileId,
            Name: ProfileNameInput,
            SignallingServerUrl: SignallingUrl,
            PinnedServerCertThumbprint: PinnedServerCertThumbprint,
            StunServers: stunList,
            TurnServerUrl: TurnServerUrl,
            TurnUsername: TurnUsername,
            IsDefault: SelectedProfile?.IsDefault ?? NetworkProfiles.Count == 0,
            UpdatedAtUtc: DateTimeOffset.UtcNow,
            TurnCredential: TurnCredential);

        var validation = NetworkProfileValidator.Validate(candidate);
        if (!validation.IsValid)
        {
            ProfileValidationMessage = validation.ErrorMessage;
            StatusMessageRaised?.Invoke("Network", validation.ErrorMessage);
            return false;
        }

        var saved = await _profileStore.SaveProfileAsync(candidate, cancellationToken);
        _editingProfileId = string.Empty;
        await ReloadNetworkProfilesAsync(cancellationToken);
        SelectedProfile = NetworkProfiles.FirstOrDefault(p => p.ProfileId == saved.ProfileId) ?? SelectedProfile;
        ProfileValidationMessage = $"Saved '{saved.Name}' securely (TURN credential DPAPI-protected if present).";

        await RecordAuditAsync("NetworkProfileSaved", "Info", null, true, $"Saved network profile '{saved.Name}' ({saved.SignallingServerUrl}).", cancellationToken);
        StatusMessageRaised?.Invoke("Network", ProfileValidationMessage);
        await RefreshAvailabilityAndPresenceAsync(cancellationToken);
        await RunDiagnosticsAsync(cancellationToken);
        return true;
    }

    public async Task<bool> DeleteSelectedProfileAsync(CancellationToken cancellationToken = default)
    {
        if (SelectedProfile is null)
        {
            return false;
        }

        var deletedName = SelectedProfile.Name;
        var deleted = await _profileStore.DeleteProfileAsync(SelectedProfile.ProfileId, cancellationToken);
        if (!deleted)
        {
            ProfileValidationMessage = "At least one network profile must remain configured.";
            return false;
        }

        await ReloadNetworkProfilesAsync(cancellationToken);
        ProfileValidationMessage = $"Deleted network profile '{deletedName}'.";
        await RecordAuditAsync("NetworkProfileDeleted", "Info", null, true, ProfileValidationMessage, cancellationToken);
        return true;
    }

    public async Task<bool> SetSelectedAsDefaultProfileAsync(CancellationToken cancellationToken = default)
    {
        if (SelectedProfile is null)
        {
            return false;
        }

        var targetId = SelectedProfile.ProfileId;
        var ok = await _profileStore.SetDefaultProfileAsync(targetId, cancellationToken);
        if (ok)
        {
            await ReloadNetworkProfilesAsync(cancellationToken);
            SelectedProfile = NetworkProfiles.FirstOrDefault(p => p.ProfileId == targetId);
            ProfileValidationMessage = $"'{SelectedProfile?.Name}' set as default network profile.";
        }

        return ok;
    }

    public async Task<bool> RenameSelectedDeviceAsync(CancellationToken cancellationToken = default)
    {
        if (SelectedTrustedDevice is null || string.IsNullOrWhiteSpace(RenameDeviceInput))
        {
            return false;
        }

        return await RenameDeviceAsync(SelectedTrustedDevice.DeviceId, RenameDeviceInput, cancellationToken);
    }

    public async Task<bool> RenameDeviceAsync(string deviceId, string newDisplayName, CancellationToken cancellationToken = default)
    {
        var ok = await _trustedDeviceStore.RenameDeviceAsync(deviceId, newDisplayName, cancellationToken);
        if (ok)
        {
            await ReloadTrustedDevicesAsync(cancellationToken);
            SelectedTrustedDevice = TrustedDevices.FirstOrDefault(d => string.Equals(d.DeviceId, deviceId, StringComparison.OrdinalIgnoreCase));
            await RecordAuditAsync("DeviceRenamed", "Info", deviceId, true, $"Renamed saved device {deviceId} to '{newDisplayName.Trim()}'.", cancellationToken);
            StatusMessageRaised?.Invoke("Devices", $"Renamed saved device to '{newDisplayName.Trim()}'.");
        }

        return ok;
    }

    public async Task RefreshAvailabilityAndPresenceAsync(CancellationToken cancellationToken = default)
    {
        AuthClient.ConfigureTlsPin(PinnedServerCertThumbprint);
        var health = await AuthClient.CheckServerHealthAsync(SignallingUrl, cancellationToken);
        IsSignallingAvailable = health.IsAvailable;
        ServerAvailabilityText = health.IsAvailable ? health.Message : $"Offline — {health.Message}";

        if (!health.IsAvailable)
        {
            MarkAllTrustedDevicesOffline();
            return;
        }

        if (IsRegisteredWithSignalling)
        {
            await AuthClient.SendHeartbeatAsync(SignallingUrl, IsInActiveSession, cancellationToken);

            var targetIds = TrustedDevices.Select(d => d.DeviceId).ToList();
            if (targetIds.Count > 0)
            {
                var statusesResp = await AuthClient.QueryDeviceStatusesAsync(SignallingUrl, targetIds, cancellationToken);
                if (statusesResp.IsSuccess && statusesResp.Data is not null)
                {
                    var map = statusesResp.Data.ToDictionary(s => s.DeviceId, StringComparer.OrdinalIgnoreCase);
                    for (var i = 0; i < TrustedDevices.Count; i++)
                    {
                        var existing = TrustedDevices[i];
                        if (map.TryGetValue(existing.DeviceId, out var presence) &&
                            (existing.OnlineStatus != presence.OnlineStatus || existing.LastSeenAtUtc != presence.LastSeenAtUtc))
                        {
                            TrustedDevices[i] = existing with
                            {
                                OnlineStatus = presence.OnlineStatus,
                                LastSeenAtUtc = presence.LastSeenAtUtc ?? existing.LastSeenAtUtc
                            };
                        }
                    }
                }
            }
        }
    }

    public async Task<bool> RegisterDeviceAsync(CancellationToken cancellationToken = default)
    {
        AuthClient.ConfigureTlsPin(PinnedServerCertThumbprint);
        var result = await AuthClient.RegisterDeviceAsync(SignallingUrl, cancellationToken);
        IsRegisteredWithSignalling = result.IsSuccess;
        RegistrationStatusText = result.IsSuccess ? "Registered" : "Registration Failed";

        if (result.IsSuccess)
        {
            await AuthClient.SendHeartbeatAsync(SignallingUrl, IsInActiveSession, cancellationToken);
        }

        await RecordAuditAsync(
            "DeviceRegistration",
            result.IsSuccess ? "Info" : "Warning",
            targetDeviceId: null,
            result.IsSuccess,
            result.IsSuccess
                ? $"Registered {_roleName} device ({ThumbprintDisplay}) at {SignallingUrl}."
                : result.Message,
            cancellationToken);

        StatusMessageRaised?.Invoke("Auth", result.IsSuccess ? $"Device registered with {SignallingUrl}." : result.Message);
        return result.IsSuccess;
    }

    public async Task SaveTrustedDeviceAsync(TrustedDevice device, CancellationToken cancellationToken = default)
    {
        await _trustedDeviceStore.SaveTrustedDeviceAsync(device, cancellationToken);
        await ReloadTrustedDevicesAsync(cancellationToken);
    }

    public async Task AddSessionHistoryAsync(SessionHistoryRecord record, CancellationToken cancellationToken = default)
    {
        await _historyStore.AddRecordAsync(record, cancellationToken);
        await ReloadHistoryAsync(cancellationToken);
    }

    public async Task RecordAuditAsync(
        string eventType,
        string severity,
        string? targetDeviceId,
        bool success,
        string summary,
        CancellationToken cancellationToken = default)
    {
        var actorId = LocalIdentity?.DeviceId ?? _roleName;
        var entry = new SecurityAuditEvent(
            Guid.NewGuid().ToString("N"),
            DateTimeOffset.UtcNow,
            eventType,
            severity,
            actorId,
            targetDeviceId,
            success,
            summary);

        await _auditStore.RecordAsync(entry, cancellationToken);
        await ReloadAuditEventsAsync(cancellationToken);
    }

    public async Task ReloadTrustedDevicesAsync(CancellationToken cancellationToken = default)
    {
        var selectedId = SelectedTrustedDevice?.DeviceId;
        var items = await _trustedDeviceStore.GetTrustedDevicesAsync(cancellationToken);
        TrustedDevices.Clear();
        foreach (var item in items)
        {
            TrustedDevices.Add(item);
        }

        SelectedTrustedDevice = selectedId is not null
            ? TrustedDevices.FirstOrDefault(d => string.Equals(d.DeviceId, selectedId, StringComparison.OrdinalIgnoreCase)) ?? TrustedDevices.FirstOrDefault()
            : TrustedDevices.FirstOrDefault();

        OnPropertyChanged(nameof(ActiveTrustedCount));
        OnPropertyChanged(nameof(RevokedDeviceCount));
    }

    public async Task ReloadHistoryAsync(CancellationToken cancellationToken = default)
    {
        var items = await _historyStore.GetHistoryAsync(cancellationToken);
        SessionHistory.Clear();
        foreach (var item in items)
        {
            SessionHistory.Add(item);
        }

        RefreshSelectedDeviceHistory();
        OnPropertyChanged(nameof(TotalHistoryCount));
        ClearHistoryCommand.RaiseCanExecuteChanged();
    }

    public async Task ReloadAuditEventsAsync(CancellationToken cancellationToken = default)
    {
        var items = await _auditStore.GetEventsAsync(cancellationToken);
        AuditEvents.Clear();
        foreach (var item in items)
        {
            AuditEvents.Add(item);
        }
    }

    public async Task RunDiagnosticsAsync(CancellationToken cancellationToken = default)
    {
        var checks = await _diagnosticsService.RunChecksAsync(cancellationToken);
        DiagnosticChecks.Clear();
        foreach (var check in checks)
        {
            DiagnosticChecks.Add(check);
        }

        LastDiagnosticsRunText = $"Checked at {DateTimeOffset.Now:HH:mm:ss}";
    }

    public async Task<bool> RevokeDeviceAsync(string deviceId, CancellationToken cancellationToken = default)
    {
        var revoked = await _trustedDeviceStore.RevokeDeviceAsync(deviceId, cancellationToken);
        if (revoked)
        {
            if (DeviceRevokedOnServerAsync is not null)
            {
                await DeviceRevokedOnServerAsync(deviceId);
            }

            await ReloadTrustedDevicesAsync(cancellationToken);
            await RecordAuditAsync("DeviceRevoked", "Warning", deviceId, true, $"Revoked trust authorization for device {deviceId}.", cancellationToken);
            StatusMessageRaised?.Invoke("Trust", $"Revoked authorization for device {deviceId}.");
        }

        return revoked;
    }

    public async Task<bool> UpdateDevicePermissionsAsync(string deviceId, bool allowViewScreen, bool allowRemoteInput, CancellationToken cancellationToken = default)
    {
        var updated = await _trustedDeviceStore.UpdatePermissionsAsync(deviceId, allowViewScreen, allowRemoteInput, cancellationToken);
        if (updated)
        {
            await ReloadTrustedDevicesAsync(cancellationToken);
            await RecordAuditAsync(
                "PermissionUpdated",
                "Info",
                deviceId,
                true,
                $"Updated device {deviceId} permissions (View={allowViewScreen}, SimulatedInput={allowRemoteInput}).",
                cancellationToken);
            StatusMessageRaised?.Invoke("Trust", $"Updated permissions for device {deviceId}.");
        }

        return updated;
    }

    public async Task<bool> RemoveDeviceAsync(string deviceId, CancellationToken cancellationToken = default)
    {
        var removed = await _trustedDeviceStore.RemoveDeviceAsync(deviceId, cancellationToken);
        if (removed)
        {
            await ReloadTrustedDevicesAsync(cancellationToken);
            await RecordAuditAsync("DeviceRemoved", "Info", deviceId, true, $"Forgot device {deviceId} from local saved devices.", cancellationToken);
            StatusMessageRaised?.Invoke("Trust", $"Forgot device {deviceId} from local saved devices.");
        }

        return removed;
    }

    public async Task ClearHistoryAsync(CancellationToken cancellationToken = default)
    {
        await _historyStore.ClearHistoryAsync(cancellationToken);
        await ReloadHistoryAsync(cancellationToken);
        StatusMessageRaised?.Invoke("History", "Cleared local session history.");
    }

    private void RefreshSelectedDeviceHistory()
    {
        SelectedDeviceHistory.Clear();
        if (SelectedTrustedDevice is null)
        {
            return;
        }

        foreach (var rec in SessionHistory.Where(h =>
                     string.Equals(h.PeerDeviceId, SelectedTrustedDevice.DeviceId, StringComparison.OrdinalIgnoreCase) ||
                     string.Equals(h.PeerDeviceName, SelectedTrustedDevice.DeviceName, StringComparison.OrdinalIgnoreCase)))
        {
            SelectedDeviceHistory.Add(rec);
        }
    }

    private void LoadProfileIntoEditor(NetworkProfile profile)
    {
        _editingProfileId = profile.ProfileId;
        ProfileNameInput = profile.Name;
        ConnectivitySettings = profile.ToConnectivitySettings();
        _signallingUrl = profile.SignallingServerUrl;
        _pinnedServerCertThumbprint = profile.PinnedServerCertThumbprint ?? string.Empty;
        _stunServersInput = string.Join(", ", profile.StunServers);
        _turnServerUrl = profile.TurnServerUrl ?? string.Empty;
        _turnUsername = profile.TurnUsername ?? string.Empty;
        _turnCredential = profile.TurnCredential ?? string.Empty;
        AuthClient.ConfigureTlsPin(profile.PinnedServerCertThumbprint);

        OnPropertyChanged(nameof(SignallingUrl));
        OnPropertyChanged(nameof(PinnedServerCertThumbprint));
        OnPropertyChanged(nameof(StunServersInput));
        OnPropertyChanged(nameof(TurnServerUrl));
        OnPropertyChanged(nameof(TurnUsername));
        OnPropertyChanged(nameof(TurnCredential));
        ProfileValidationMessage = $"Active profile: '{profile.Name}'" + (profile.IsDefault ? " (Default)" : string.Empty);
    }

    private void MarkAllTrustedDevicesOffline()
    {
        for (var i = 0; i < TrustedDevices.Count; i++)
        {
            var current = TrustedDevices[i];
            if (current.OnlineStatus != DeviceOnlineStatus.Offline)
            {
                TrustedDevices[i] = current with { OnlineStatus = DeviceOnlineStatus.Offline };
            }
        }
    }

    private void StartAvailabilityMonitor()
    {
        _monitorCts?.Cancel();
        _monitorCts?.Dispose();
        _monitorCts = new CancellationTokenSource();
        var ct = _monitorCts.Token;
        _ = MonitorLoopAsync(ct);
    }

    private async Task MonitorLoopAsync(CancellationToken ct)
    {
        try
        {
            while (!ct.IsCancellationRequested)
            {
                await Task.Delay(TimeSpan.FromSeconds(8), ct);
                await RefreshAvailabilityAndPresenceAsync(ct);
            }
        }
        catch (OperationCanceledException)
        {
            // Expected on shutdown.
        }
    }

    public void Dispose()
    {
        _monitorCts?.Cancel();
        _monitorCts?.Dispose();
        _monitorCts = null;
    }
}
