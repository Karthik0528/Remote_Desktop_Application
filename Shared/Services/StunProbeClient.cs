using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;

namespace Shared.Services;

public sealed record StunProbeResult(
    bool IsReachable,
    string Server,
    int? RoundTripMs,
    string? MappedEndpoint,
    string Message);

/// <summary>
/// Performs lightweight RFC 5389 STUN Binding probes over UDP to verify internet/NAT connectivity.
/// </summary>
public static class StunProbeClient
{
    public static async Task<StunProbeResult> ProbeAsync(string stunUri, TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        if (!TryParseStunUri(stunUri, out var host, out var port))
        {
            return new StunProbeResult(false, stunUri, null, null, $"Invalid STUN URI '{stunUri}'.");
        }

        var effectiveTimeout = timeout ?? TimeSpan.FromMilliseconds(2500);
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        cts.CancelAfter(effectiveTimeout);

        try
        {
            var addresses = await Dns.GetHostAddressesAsync(host, cts.Token).ConfigureAwait(false);
            var ipv4 = addresses.FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork) ?? addresses.FirstOrDefault();
            if (ipv4 is null)
            {
                return new StunProbeResult(false, stunUri, null, null, $"DNS lookup returned no addresses for {host}.");
            }

            using var udp = new UdpClient(ipv4.AddressFamily);
            var endpoint = new IPEndPoint(ipv4, port);
            var txId = RandomNumberGenerator.GetBytes(12);
            var request = BuildBindingRequest(txId);

            var sw = Stopwatch.StartNew();
            await udp.SendAsync(request, endpoint, cts.Token).ConfigureAwait(false);
            var receiveResult = await udp.ReceiveAsync(cts.Token).ConfigureAwait(false);
            sw.Stop();

            if (!TryValidateBindingResponse(receiveResult.Buffer, txId, out var mappedEndpoint))
            {
                return new StunProbeResult(false, stunUri, (int)sw.ElapsedMilliseconds, null, $"Invalid STUN response from {host}:{port}.");
            }

            return new StunProbeResult(
                true,
                stunUri,
                (int)sw.ElapsedMilliseconds,
                mappedEndpoint,
                mappedEndpoint is not null
                    ? $"Reachable ({sw.ElapsedMilliseconds} ms) • Reflexive {mappedEndpoint}"
                    : $"Reachable ({sw.ElapsedMilliseconds} ms)");
        }
        catch (OperationCanceledException)
        {
            return new StunProbeResult(false, stunUri, null, null, $"Timed out probing STUN server {host}:{port}.");
        }
        catch (Exception ex) when (ex is SocketException)
        {
            return new StunProbeResult(false, stunUri, null, null, $"STUN probe failed for {host}:{port}: {ex.Message}");
        }
    }

    public static bool TryParseStunUri(string? uri, out string host, out int port)
    {
        host = string.Empty;
        port = 3478;
        if (string.IsNullOrWhiteSpace(uri))
        {
            return false;
        }

        var trimmed = uri.Trim();
        if (trimmed.StartsWith("stun:", StringComparison.OrdinalIgnoreCase))
        {
            trimmed = trimmed["stun:".Length..];
        }
        else if (trimmed.StartsWith("stuns:", StringComparison.OrdinalIgnoreCase))
        {
            trimmed = trimmed["stuns:".Length..];
            port = 5349;
        }

        var colonIndex = trimmed.LastIndexOf(':');
        if (colonIndex > 0 && int.TryParse(trimmed[(colonIndex + 1)..], out var parsedPort) && parsedPort is > 0 and <= 65535)
        {
            host = trimmed[..colonIndex];
            port = parsedPort;
            return !string.IsNullOrWhiteSpace(host);
        }

        host = trimmed;
        return !string.IsNullOrWhiteSpace(host);
    }

    private static byte[] BuildBindingRequest(byte[] transactionId)
    {
        // RFC 5389 20-byte header: Type=0x0001, Length=0x0000, MagicCookie=0x2112A442, TxId=12 bytes.
        var packet = new byte[20];
        packet[0] = 0x00;
        packet[1] = 0x01;
        packet[2] = 0x00;
        packet[3] = 0x00;
        packet[4] = 0x21;
        packet[5] = 0x12;
        packet[6] = 0xA4;
        packet[7] = 0x42;
        Buffer.BlockCopy(transactionId, 0, packet, 8, 12);
        return packet;
    }

    private static bool TryValidateBindingResponse(byte[] buffer, byte[] expectedTxId, out string? mappedEndpoint)
    {
        mappedEndpoint = null;
        if (buffer.Length < 20)
        {
            return false;
        }

        // Binding Success Response = 0x0101, Magic Cookie = 0x2112A442.
        if (buffer[0] != 0x01 || buffer[1] != 0x01 ||
            buffer[4] != 0x21 || buffer[5] != 0x12 || buffer[6] != 0xA4 || buffer[7] != 0x42)
        {
            return false;
        }

        for (var i = 0; i < 12; i++)
        {
            if (buffer[8 + i] != expectedTxId[i])
            {
                return false;
            }
        }

        var offset = 20;
        while (offset + 4 <= buffer.Length)
        {
            var attrType = (buffer[offset] << 8) | buffer[offset + 1];
            var attrLen = (buffer[offset + 2] << 8) | buffer[offset + 3];
            offset += 4;
            if (offset + attrLen > buffer.Length)
            {
                break;
            }

            // XOR-MAPPED-ADDRESS (0x0020), IPv4 (family 0x01).
            if (attrType == 0x0020 && attrLen >= 8 && buffer[offset + 1] == 0x01)
            {
                var xPort = ((buffer[offset + 2] << 8) | buffer[offset + 3]) ^ 0x2112;
                var ipBytes = new byte[4];
                ipBytes[0] = (byte)(buffer[offset + 4] ^ 0x21);
                ipBytes[1] = (byte)(buffer[offset + 5] ^ 0x12);
                ipBytes[2] = (byte)(buffer[offset + 6] ^ 0xA4);
                ipBytes[3] = (byte)(buffer[offset + 7] ^ 0x42);
                mappedEndpoint = $"{new IPAddress(ipBytes)}:{xPort}";
                break;
            }

            var paddedLen = (attrLen + 3) & ~3;
            offset += paddedLen;
        }

        return true;
    }
}
