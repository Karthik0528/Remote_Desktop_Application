using Microsoft.Data.Sqlite;
using Shared.Enums;

namespace Signalling.Data;

public sealed record PersistedRegisteredDevice(
    string DeviceId,
    string DisplayName,
    string Platform,
    string PublicKeySpkiBase64,
    string PublicKeyThumbprint,
    DateTimeOffset RegisteredAtUtc,
    DateTimeOffset LastSeenAtUtc);

public sealed record PersistedDeviceAuthorization(
    string HostDeviceId,
    string ControllerDeviceId,
    DeviceTrustState TrustState,
    bool AllowViewScreen,
    bool AllowRemoteInput,
    DateTimeOffset UpdatedAtUtc,
    DateTimeOffset? RevokedAtUtc);

/// <summary>
/// SQLite-backed persistent storage for registered cryptographic device identities,
/// host-to-controller trust/revocation records, and server security audit logs.
/// Transient auth challenges and active session permissions are intentionally NOT persisted here.
/// </summary>
public sealed class SignallingSqliteStore
{
    public const int LatestSchemaVersion = 1;

    private readonly string _connectionString;
    private readonly SemaphoreSlim _writeGate = new(1, 1);

    public SignallingSqliteStore(string? databasePath = null)
    {
        var resolvedPath = string.IsNullOrWhiteSpace(databasePath)
            ? GetDefaultDatabasePath()
            : databasePath;

        if (!string.Equals(resolvedPath, ":memory:", StringComparison.OrdinalIgnoreCase))
        {
            var dir = Path.GetDirectoryName(resolvedPath);
            if (!string.IsNullOrEmpty(dir))
            {
                Directory.CreateDirectory(dir);
            }
        }

        var builder = new SqliteConnectionStringBuilder
        {
            DataSource = resolvedPath,
            Mode = SqliteOpenMode.ReadWriteCreate,
            Pooling = false
        };
        _connectionString = builder.ToString();
        DatabasePath = resolvedPath;
    }

    public string DatabasePath { get; }

    public void InitializeAndMigrate()
    {
        _writeGate.Wait();
        try
        {
            using var connection = OpenConnection();
            ApplyPragmas(connection);

            using (var cmd = connection.CreateCommand())
            {
                cmd.CommandText = """
                    CREATE TABLE IF NOT EXISTS schema_migrations (
                        version INTEGER PRIMARY KEY,
                        name TEXT NOT NULL,
                        applied_at_utc TEXT NOT NULL
                    );
                    """;
                cmd.ExecuteNonQuery();
            }

            var currentVersion = GetSchemaVersion(connection);
            if (currentVersion < 1)
            {
                ApplyMigration1(connection);
            }
        }
        finally
        {
            _writeGate.Release();
        }
    }

    public int GetSchemaVersion()
    {
        using var connection = OpenConnection();
        return GetSchemaVersion(connection);
    }

    public PersistedRegisteredDevice? GetRegisteredDevice(string deviceId)
    {
        if (string.IsNullOrWhiteSpace(deviceId))
        {
            return null;
        }

        using var connection = OpenConnection();
        using var cmd = connection.CreateCommand();
        cmd.CommandText = """
            SELECT device_id, display_name, platform, public_key_spki_base64, public_key_thumbprint, registered_at_utc, last_seen_at_utc
            FROM registered_devices
            WHERE device_id = $deviceId;
            """;
        cmd.Parameters.AddWithValue("$deviceId", deviceId.Trim());

        using var reader = cmd.ExecuteReader();
        if (!reader.Read())
        {
            return null;
        }

        return new PersistedRegisteredDevice(
            reader.GetString(0),
            reader.GetString(1),
            reader.GetString(2),
            reader.GetString(3),
            reader.GetString(4),
            DateTimeOffset.Parse(reader.GetString(5)),
            DateTimeOffset.Parse(reader.GetString(6)));
    }

    public void UpsertRegisteredDevice(PersistedRegisteredDevice device)
    {
        _writeGate.Wait();
        try
        {
            using var connection = OpenConnection();
            using var cmd = connection.CreateCommand();
            cmd.CommandText = """
                INSERT INTO registered_devices (
                    device_id, display_name, platform, public_key_spki_base64, public_key_thumbprint, registered_at_utc, last_seen_at_utc
                ) VALUES (
                    $deviceId, $displayName, $platform, $spki, $thumbprint, $registeredAt, $lastSeenAt
                )
                ON CONFLICT(device_id) DO UPDATE SET
                    display_name = excluded.display_name,
                    platform = excluded.platform,
                    last_seen_at_utc = excluded.last_seen_at_utc;
                """;
            cmd.Parameters.AddWithValue("$deviceId", device.DeviceId);
            cmd.Parameters.AddWithValue("$displayName", device.DisplayName);
            cmd.Parameters.AddWithValue("$platform", device.Platform);
            cmd.Parameters.AddWithValue("$spki", device.PublicKeySpkiBase64);
            cmd.Parameters.AddWithValue("$thumbprint", device.PublicKeyThumbprint);
            cmd.Parameters.AddWithValue("$registeredAt", device.RegisteredAtUtc.UtcDateTime.ToString("O"));
            cmd.Parameters.AddWithValue("$lastSeenAt", device.LastSeenAtUtc.UtcDateTime.ToString("O"));
            cmd.ExecuteNonQuery();
        }
        finally
        {
            _writeGate.Release();
        }
    }

    public PersistedDeviceAuthorization? GetAuthorization(string hostDeviceId, string controllerDeviceId)
    {
        using var connection = OpenConnection();
        using var cmd = connection.CreateCommand();
        cmd.CommandText = """
            SELECT host_device_id, controller_device_id, trust_state, allow_view_screen, allow_remote_input, updated_at_utc, revoked_at_utc
            FROM device_authorizations
            WHERE host_device_id = $hostId AND controller_device_id = $controllerId;
            """;
        cmd.Parameters.AddWithValue("$hostId", hostDeviceId);
        cmd.Parameters.AddWithValue("$controllerId", controllerDeviceId);

        using var reader = cmd.ExecuteReader();
        if (!reader.Read())
        {
            return null;
        }

        return new PersistedDeviceAuthorization(
            reader.GetString(0),
            reader.GetString(1),
            (DeviceTrustState)reader.GetInt32(2),
            reader.GetInt32(3) != 0,
            reader.GetInt32(4) != 0,
            DateTimeOffset.Parse(reader.GetString(5)),
            reader.IsDBNull(6) ? null : DateTimeOffset.Parse(reader.GetString(6)));
    }

    public void UpsertAuthorization(PersistedDeviceAuthorization authorization)
    {
        _writeGate.Wait();
        try
        {
            using var connection = OpenConnection();
            using var cmd = connection.CreateCommand();
            cmd.CommandText = """
                INSERT INTO device_authorizations (
                    host_device_id, controller_device_id, trust_state, allow_view_screen, allow_remote_input, updated_at_utc, revoked_at_utc
                ) VALUES (
                    $hostId, $controllerId, $trustState, $allowView, $allowInput, $updatedAt, $revokedAt
                )
                ON CONFLICT(host_device_id, controller_device_id) DO UPDATE SET
                    trust_state = excluded.trust_state,
                    allow_view_screen = excluded.allow_view_screen,
                    allow_remote_input = excluded.allow_remote_input,
                    updated_at_utc = excluded.updated_at_utc,
                    revoked_at_utc = excluded.revoked_at_utc;
                """;
            cmd.Parameters.AddWithValue("$hostId", authorization.HostDeviceId);
            cmd.Parameters.AddWithValue("$controllerId", authorization.ControllerDeviceId);
            cmd.Parameters.AddWithValue("$trustState", (int)authorization.TrustState);
            cmd.Parameters.AddWithValue("$allowView", authorization.AllowViewScreen ? 1 : 0);
            cmd.Parameters.AddWithValue("$allowInput", authorization.AllowRemoteInput ? 1 : 0);
            cmd.Parameters.AddWithValue("$updatedAt", authorization.UpdatedAtUtc.UtcDateTime.ToString("O"));
            cmd.Parameters.AddWithValue("$revokedAt", authorization.RevokedAtUtc is DateTimeOffset revoked
                ? revoked.UtcDateTime.ToString("O")
                : DBNull.Value);
            cmd.ExecuteNonQuery();
        }
        finally
        {
            _writeGate.Release();
        }
    }

    public void AppendAuditEvent(string eventType, string actorDeviceId, string? targetDeviceId, bool success, string summary, DateTimeOffset timestampUtc)
    {
        _writeGate.Wait();
        try
        {
            using var connection = OpenConnection();
            using var cmd = connection.CreateCommand();
            cmd.CommandText = """
                INSERT INTO server_audit_events (
                    event_id, timestamp_utc, event_type, actor_device_id, target_device_id, success, summary
                ) VALUES (
                    $eventId, $ts, $eventType, $actor, $target, $success, $summary
                );
                """;
            cmd.Parameters.AddWithValue("$eventId", Guid.NewGuid().ToString("N"));
            cmd.Parameters.AddWithValue("$ts", timestampUtc.UtcDateTime.ToString("O"));
            cmd.Parameters.AddWithValue("$eventType", eventType);
            cmd.Parameters.AddWithValue("$actor", actorDeviceId);
            cmd.Parameters.AddWithValue("$target", (object?)targetDeviceId ?? DBNull.Value);
            cmd.Parameters.AddWithValue("$success", success ? 1 : 0);
            cmd.Parameters.AddWithValue("$summary", summary);
            cmd.ExecuteNonQuery();
        }
        finally
        {
            _writeGate.Release();
        }
    }

    public int GetAuditEventCount()
    {
        using var connection = OpenConnection();
        using var cmd = connection.CreateCommand();
        cmd.CommandText = "SELECT COUNT(*) FROM server_audit_events;";
        return Convert.ToInt32(cmd.ExecuteScalar());
    }

    private SqliteConnection OpenConnection()
    {
        var connection = new SqliteConnection(_connectionString);
        connection.Open();
        return connection;
    }

    private static void ApplyPragmas(SqliteConnection connection)
    {
        using var cmd = connection.CreateCommand();
        cmd.CommandText = """
            PRAGMA journal_mode = WAL;
            PRAGMA foreign_keys = ON;
            PRAGMA busy_timeout = 5000;
            """;
        cmd.ExecuteNonQuery();
    }

    private static int GetSchemaVersion(SqliteConnection connection)
    {
        using var cmd = connection.CreateCommand();
        cmd.CommandText = "SELECT COALESCE(MAX(version), 0) FROM schema_migrations;";
        return Convert.ToInt32(cmd.ExecuteScalar());
    }

    private static void ApplyMigration1(SqliteConnection connection)
    {
        using var tx = connection.BeginTransaction();
        using var cmd = connection.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = """
            CREATE TABLE IF NOT EXISTS registered_devices (
                device_id TEXT PRIMARY KEY COLLATE NOCASE,
                display_name TEXT NOT NULL,
                platform TEXT NOT NULL,
                public_key_spki_base64 TEXT NOT NULL,
                public_key_thumbprint TEXT NOT NULL,
                registered_at_utc TEXT NOT NULL,
                last_seen_at_utc TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS device_authorizations (
                host_device_id TEXT NOT NULL COLLATE NOCASE,
                controller_device_id TEXT NOT NULL COLLATE NOCASE,
                trust_state INTEGER NOT NULL,
                allow_view_screen INTEGER NOT NULL DEFAULT 0,
                allow_remote_input INTEGER NOT NULL DEFAULT 0,
                updated_at_utc TEXT NOT NULL,
                revoked_at_utc TEXT NULL,
                PRIMARY KEY (host_device_id, controller_device_id),
                FOREIGN KEY (host_device_id) REFERENCES registered_devices(device_id) ON DELETE CASCADE,
                FOREIGN KEY (controller_device_id) REFERENCES registered_devices(device_id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS server_audit_events (
                event_id TEXT PRIMARY KEY,
                timestamp_utc TEXT NOT NULL,
                event_type TEXT NOT NULL,
                actor_device_id TEXT NOT NULL,
                target_device_id TEXT NULL,
                success INTEGER NOT NULL,
                summary TEXT NOT NULL
            );

            INSERT INTO schema_migrations (version, name, applied_at_utc)
            VALUES (1, 'v1_initial_registry_and_authorizations', $appliedAt);
            """;
        cmd.Parameters.AddWithValue("$appliedAt", DateTimeOffset.UtcNow.UtcDateTime.ToString("O"));
        cmd.ExecuteNonQuery();
        tx.Commit();
    }

    public static string GetDefaultDatabasePath() =>
        Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "RemoteDesktop",
            "Signalling",
            "signalling.db");
}
