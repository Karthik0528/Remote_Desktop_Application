using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Text.Json;
using SIPSorcery.Net;
using Shared.Enums;
using Shared.Models;

namespace Shared.WebRtc;

/// <summary>
/// Builds SIPSorcery RTCConfiguration from user-configurable STUN/TURN settings.
/// </summary>
public static class WebRtcIceConfigBuilder
{
    public static RTCConfiguration BuildConfiguration(ConnectivitySettings settings)
    {
        var iceServers = new List<RTCIceServer>();

        foreach (var stun in settings.StunServers.Where(s => !string.IsNullOrWhiteSpace(s)))
        {
            iceServers.Add(new RTCIceServer { urls = stun.Trim() });
        }

        if (!string.IsNullOrWhiteSpace(settings.TurnServerUrl))
        {
            iceServers.Add(new RTCIceServer
            {
                urls = settings.TurnServerUrl.Trim(),
                username = settings.TurnUsername,
                credential = settings.TurnCredential
            });
        }

        return new RTCConfiguration
        {
            iceServers = iceServers
        };
    }
}

public sealed record ReassembledScreenFrame(
    uint FrameId,
    int Width,
    int Height,
    long SentTimestampMs,
    byte[] JpegBytes);

/// <summary>
/// Splits encoded JPEG frames into SCTP-safe chunks and reassembles them on the receiver.
/// </summary>
public static class ScreenFramePacketizer
{
    public const int HeaderSize = 28;
    public const int DefaultMaxChunkPayloadBytes = 14_000;
    private const uint Magic = 0x52444652; // 'RDFR'

    public static IReadOnlyList<byte[]> SplitFrame(
        uint frameId,
        int width,
        int height,
        long sentTimestampMs,
        ReadOnlySpan<byte> jpegBytes,
        int maxChunkPayloadBytes = DefaultMaxChunkPayloadBytes)
    {
        if (jpegBytes.IsEmpty)
        {
            return Array.Empty<byte[]>();
        }

        var chunkSize = Math.Clamp(maxChunkPayloadBytes, 512, 32_000);
        var totalChunks = (ushort)((jpegBytes.Length + chunkSize - 1) / chunkSize);
        var packets = new List<byte[]>(totalChunks);

        for (ushort i = 0; i < totalChunks; i++)
        {
            var offset = i * chunkSize;
            var len = Math.Min(chunkSize, jpegBytes.Length - offset);
            var packet = new byte[HeaderSize + len];
            var span = packet.AsSpan();

            BinaryPrimitives.WriteUInt32LittleEndian(span[..4], Magic);
            BinaryPrimitives.WriteUInt32LittleEndian(span[4..8], frameId);
            BinaryPrimitives.WriteUInt16LittleEndian(span[8..10], i);
            BinaryPrimitives.WriteUInt16LittleEndian(span[10..12], totalChunks);
            BinaryPrimitives.WriteInt32LittleEndian(span[12..16], width);
            BinaryPrimitives.WriteInt32LittleEndian(span[16..20], height);
            BinaryPrimitives.WriteInt64LittleEndian(span[20..28], sentTimestampMs);

            jpegBytes.Slice(offset, len).CopyTo(span[HeaderSize..]);
            packets.Add(packet);
        }

        return packets;
    }

    public static bool TryParseChunk(
        ReadOnlySpan<byte> packet,
        out uint frameId,
        out ushort chunkIndex,
        out ushort totalChunks,
        out int width,
        out int height,
        out long sentTimestampMs,
        out ReadOnlySpan<byte> payload)
    {
        frameId = 0;
        chunkIndex = 0;
        totalChunks = 0;
        width = 0;
        height = 0;
        sentTimestampMs = 0;
        payload = default;

        if (packet.Length <= HeaderSize)
        {
            return false;
        }

        if (BinaryPrimitives.ReadUInt32LittleEndian(packet[..4]) != Magic)
        {
            return false;
        }

        frameId = BinaryPrimitives.ReadUInt32LittleEndian(packet[4..8]);
        chunkIndex = BinaryPrimitives.ReadUInt16LittleEndian(packet[8..10]);
        totalChunks = BinaryPrimitives.ReadUInt16LittleEndian(packet[10..12]);
        width = BinaryPrimitives.ReadInt32LittleEndian(packet[12..16]);
        height = BinaryPrimitives.ReadInt32LittleEndian(packet[16..20]);
        sentTimestampMs = BinaryPrimitives.ReadInt64LittleEndian(packet[20..28]);

        if (totalChunks == 0 || chunkIndex >= totalChunks)
        {
            return false;
        }

        payload = packet[HeaderSize..];
        return true;
    }
}

/// <summary>
/// Reassembles incoming screen frame chunks while bounding memory for incomplete frames.
/// </summary>
public sealed class ScreenFrameReassembler
{
    private readonly Dictionary<uint, PendingFrameBuffer> _pending = new();
    private uint _latestCompletedFrameId;

    public long DroppedIncompleteFrames { get; private set; }

    public ReassembledScreenFrame? AddChunk(ReadOnlySpan<byte> packet)
    {
        if (!ScreenFramePacketizer.TryParseChunk(
                packet,
                out var frameId,
                out var chunkIndex,
                out var totalChunks,
                out var width,
                out var height,
                out var sentTimestampMs,
                out var payload))
        {
            return null;
        }

        if (frameId <= _latestCompletedFrameId && _latestCompletedFrameId > 0)
        {
            return null;
        }

        if (!_pending.TryGetValue(frameId, out var buffer))
        {
            buffer = new PendingFrameBuffer(frameId, width, height, sentTimestampMs, totalChunks);
            _pending[frameId] = buffer;
        }

        buffer.SetChunk(chunkIndex, payload.ToArray());

        if (buffer.IsComplete)
        {
            _latestCompletedFrameId = frameId;
            _pending.Remove(frameId);
            EvictOlderThan(frameId);
            return buffer.Build();
        }

        if (_pending.Count > 4 && frameId > 3)
        {
            EvictOlderThan(frameId - 2);
        }

        return null;
    }

    private void EvictOlderThan(uint thresholdFrameId)
    {
        var stale = _pending.Keys.Where(id => id < thresholdFrameId).ToList();
        foreach (var id in stale)
        {
            _pending.Remove(id);
            DroppedIncompleteFrames++;
        }
    }

    private sealed class PendingFrameBuffer
    {
        private readonly byte[]?[] _chunks;
        private int _receivedCount;

        public PendingFrameBuffer(uint frameId, int width, int height, long sentTimestampMs, ushort totalChunks)
        {
            FrameId = frameId;
            Width = width;
            Height = height;
            SentTimestampMs = sentTimestampMs;
            _chunks = new byte[totalChunks][];
        }

        public uint FrameId { get; }
        public int Width { get; }
        public int Height { get; }
        public long SentTimestampMs { get; }
        public bool IsComplete => _receivedCount == _chunks.Length;

        public void SetChunk(ushort index, byte[] data)
        {
            if (_chunks[index] is null)
            {
                _chunks[index] = data;
                _receivedCount++;
            }
        }

        public ReassembledScreenFrame Build()
        {
            var totalLen = _chunks.Sum(c => c?.Length ?? 0);
            var combined = new byte[totalLen];
            var offset = 0;
            foreach (var chunk in _chunks)
            {
                if (chunk is not null)
                {
                    Buffer.BlockCopy(chunk, 0, combined, offset, chunk.Length);
                    offset += chunk.Length;
                }
            }

            return new ReassembledScreenFrame(FrameId, Width, Height, SentTimestampMs, combined);
        }
    }
}

public sealed record SimulatedSandboxEvent(
    string EventKind,
    int CanvasX,
    int CanvasY,
    string Detail,
    DateTimeOffset TimestampUtc);

/// <summary>
/// Manages an encrypted WebRTC RTCPeerConnection and DataChannels for consent-based screen sharing, telemetry,
/// isolated simulated assistance sandbox events (never injecting OS input), and backpressure control.
/// </summary>
public sealed class WebRtcScreenSession : IDisposable
{
    private const byte PingOpcode = 0x01;
    private const byte PongOpcode = 0x02;
    private const byte SandboxEventOpcode = 0x03;
    public const ulong HighWaterMarkBytes = 393_216;
    public const ulong LowWaterMarkBytes = 131_072;

    private readonly RTCPeerConnection _peerConnection;
    private readonly ScreenFrameReassembler _reassembler = new();
    private readonly Shared.Diagnostics.ProcessPerformanceSampler _perfSampler = new();
    private readonly object _metricsLock = new();
    private readonly Stopwatch _rateWindow = Stopwatch.StartNew();

    private RTCDataChannel? _screenChannel;
    private RTCDataChannel? _telemetryChannel;
    private uint _nextFrameId;
    private int _framesInWindow;
    private long _bytesInWindow;
    private long _framesSent;
    private long _framesDroppedBackpressure;
    private double _lastEncodeMs;
    private double _encodeMsAccum;
    private int _encodeSamples;
    private int? _lastMeasuredRttMs;
    private string _lastResolution = "-- x --";
    private TransportPath _transportPath = TransportPath.None;
    private bool _isBackpressured;
    private DateTimeOffset _lastActivityUtc = DateTimeOffset.UtcNow;
    private bool _disposed;

    public WebRtcScreenSession(ConnectivitySettings settings, bool isOfferer)
    {
        IsOfferer = isOfferer;
        _peerConnection = new RTCPeerConnection(WebRtcIceConfigBuilder.BuildConfiguration(settings));

        _peerConnection.onicecandidate += candidate =>
        {
            if (candidate is null || _disposed)
            {
                return;
            }

            UpdateTransportHint(candidate.type);
            var init = new RTCIceCandidateInit
            {
                candidate = candidate.ToString(),
                sdpMid = candidate.sdpMid,
                sdpMLineIndex = candidate.sdpMLineIndex
            };
            OnLocalIceCandidate?.Invoke(JsonSerializer.Serialize(init));
        };

        _peerConnection.oniceconnectionstatechange += state =>
        {
            OnIceConnectionStateChanged?.Invoke(state);
        };

        _peerConnection.ondatachannel += channel =>
        {
            AttachDataChannel(channel);
        };
    }

    public bool IsOfferer { get; }
    public bool IsScreenChannelOpen => !_disposed && _screenChannel?.readyState == RTCDataChannelState.open;
    public ulong BufferedAmountBytes => _screenChannel?.bufferedAmount ?? 0;
    public long FramesSent => Interlocked.Read(ref _framesSent);
    public long FramesDroppedBackpressure => Interlocked.Read(ref _framesDroppedBackpressure);
    public long DroppedIncompleteFrames => _reassembler.DroppedIncompleteFrames;
    public DateTimeOffset LastActivityUtc => _lastActivityUtc;

    public bool HasBackpressure
    {
        get
        {
            var buffered = BufferedAmountBytes;
            if (_isBackpressured)
            {
                if (buffered <= LowWaterMarkBytes)
                {
                    _isBackpressured = false;
                }
            }
            else if (buffered > HighWaterMarkBytes)
            {
                _isBackpressured = true;
            }

            return _isBackpressured;
        }
    }

    public event Action<string>? OnLocalSdpReady;
    public event Action<string>? OnLocalIceCandidate;
    public event Action<RTCIceConnectionState>? OnIceConnectionStateChanged;
    public event Action<ReassembledScreenFrame>? OnFrameReceived;
    public event Action<SessionMetrics>? OnMetricsMeasured;
    public event Action<SimulatedSandboxEvent>? OnSimulatedSandboxEventReceived;

    public async Task<string> CreateAndStartOfferAsync()
    {
        _screenChannel = await _peerConnection.createDataChannel("screen-frames", new RTCDataChannelInit { ordered = true }).ConfigureAwait(false);
        AttachDataChannel(_screenChannel);

        _telemetryChannel = await _peerConnection.createDataChannel("telemetry", new RTCDataChannelInit { ordered = false, maxRetransmits = 0 }).ConfigureAwait(false);
        AttachDataChannel(_telemetryChannel);

        var offer = _peerConnection.createOffer(null);
        await _peerConnection.setLocalDescription(offer).ConfigureAwait(false);
        var json = JsonSerializer.Serialize(offer);
        OnLocalSdpReady?.Invoke(json);
        return json;
    }

    public async Task<string?> HandleRemoteSdpAsync(string sdpJson)
    {
        var remote = JsonSerializer.Deserialize<RTCSessionDescriptionInit>(sdpJson);
        if (remote is null)
        {
            return null;
        }

        var result = _peerConnection.setRemoteDescription(remote);
        if (result != SetDescriptionResultEnum.OK)
        {
            throw new InvalidOperationException($"Failed to apply remote WebRTC SDP ({result}).");
        }

        if (remote.type == RTCSdpType.offer)
        {
            var answer = _peerConnection.createAnswer(null);
            await _peerConnection.setLocalDescription(answer).ConfigureAwait(false);
            var answerJson = JsonSerializer.Serialize(answer);
            OnLocalSdpReady?.Invoke(answerJson);
            return answerJson;
        }

        return null;
    }

    public void AddRemoteIceCandidate(string candidateJson)
    {
        if (_disposed)
        {
            return;
        }

        var init = JsonSerializer.Deserialize<RTCIceCandidateInit>(candidateJson);
        if (init is not null && !string.IsNullOrWhiteSpace(init.candidate))
        {
            _peerConnection.addIceCandidate(init);
        }
    }

    public bool TrySendFrame(byte[] jpegBytes, int width, int height, double encodeMs = 0)
    {
        if (!IsScreenChannelOpen || jpegBytes.Length == 0)
        {
            return false;
        }

        if (HasBackpressure)
        {
            Interlocked.Increment(ref _framesDroppedBackpressure);
            return false;
        }

        var frameId = Interlocked.Increment(ref _nextFrameId);
        var sentMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        var packets = ScreenFramePacketizer.SplitFrame(frameId, width, height, sentMs, jpegBytes);
        foreach (var packet in packets)
        {
            _screenChannel!.send(packet, 0, packet.Length);
        }

        Interlocked.Increment(ref _framesSent);
        _lastActivityUtc = DateTimeOffset.UtcNow;
        RecordTrafficStats(jpegBytes.Length, width, height, encodeMs);
        return true;
    }

    public void SendTelemetryPing()
    {
        if (_disposed || _telemetryChannel?.readyState != RTCDataChannelState.open)
        {
            return;
        }

        var packet = new byte[9];
        packet[0] = PingOpcode;
        BinaryPrimitives.WriteInt64LittleEndian(packet.AsSpan(1, 8), Stopwatch.GetTimestamp());
        _telemetryChannel.send(packet, 0, packet.Length);
    }

    public bool SendSimulatedSandboxEvent(SimulatedSandboxEvent sandboxEvent)
    {
        if (_disposed || _telemetryChannel?.readyState != RTCDataChannelState.open)
        {
            return false;
        }

        var jsonBytes = System.Text.Encoding.UTF8.GetBytes(JsonSerializer.Serialize(sandboxEvent));
        var packet = new byte[1 + jsonBytes.Length];
        packet[0] = SandboxEventOpcode;
        Buffer.BlockCopy(jsonBytes, 0, packet, 1, jsonBytes.Length);
        _telemetryChannel.send(packet, 0, packet.Length);
        return true;
    }

    private void AttachDataChannel(RTCDataChannel channel)
    {
        if (string.Equals(channel.label, "screen-frames", StringComparison.Ordinal))
        {
            _screenChannel = channel;
            channel.onopen += () => _lastActivityUtc = DateTimeOffset.UtcNow;
            channel.onmessage += (_, _, data) =>
            {
                _lastActivityUtc = DateTimeOffset.UtcNow;
                var frame = _reassembler.AddChunk(data);
                if (frame is not null)
                {
                    RecordTrafficStats(frame.JpegBytes.Length, frame.Width, frame.Height, 0);
                    OnFrameReceived?.Invoke(frame);
                }
            };
        }
        else if (string.Equals(channel.label, "telemetry", StringComparison.Ordinal))
        {
            _telemetryChannel = channel;
            channel.onopen += () => _lastActivityUtc = DateTimeOffset.UtcNow;
            channel.onmessage += (_, _, data) =>
            {
                _lastActivityUtc = DateTimeOffset.UtcNow;
                if (data.Length > 1 && data[0] == SandboxEventOpcode)
                {
                    try
                    {
                        var json = System.Text.Encoding.UTF8.GetString(data, 1, data.Length - 1);
                        var ev = JsonSerializer.Deserialize<SimulatedSandboxEvent>(json);
                        if (ev is not null)
                        {
                            OnSimulatedSandboxEventReceived?.Invoke(ev);
                        }
                    }
                    catch
                    {
                        // Ignore malformed sandbox payload.
                    }
                    return;
                }

                if (data.Length < 9)
                {
                    return;
                }

                if (data[0] == PingOpcode)
                {
                    var reply = new byte[9];
                    reply[0] = PongOpcode;
                    Buffer.BlockCopy(data, 1, reply, 1, 8);
                    if (channel.readyState == RTCDataChannelState.open)
                    {
                        channel.send(reply, 0, reply.Length);
                    }
                }
                else if (data[0] == PongOpcode)
                {
                    var sentTicks = BinaryPrimitives.ReadInt64LittleEndian(data.AsSpan(1, 8));
                    var rttMs = (int)Math.Max(0, (Stopwatch.GetTimestamp() - sentTicks) * 1000.0 / Stopwatch.Frequency);
                    lock (_metricsLock)
                    {
                        _lastMeasuredRttMs = rttMs;
                    }
                }
            };
        }
    }

    private void RecordTrafficStats(int byteCount, int width, int height, double encodeMs)
    {
        SessionMetrics? snapshot = null;
        lock (_metricsLock)
        {
            _framesInWindow++;
            _bytesInWindow += byteCount;
            _lastResolution = $"{width} x {height}";
            if (encodeMs > 0)
            {
                _encodeMsAccum += encodeMs;
                _encodeSamples++;
                _lastEncodeMs = _encodeMsAccum / _encodeSamples;
            }

            var elapsedSec = _rateWindow.Elapsed.TotalSeconds;
            if (elapsedSec >= 1.0)
            {
                var perf = _perfSampler.Sample();
                var fps = _framesInWindow / elapsedSec;
                var mbps = (_bytesInWindow * 8.0) / (elapsedSec * 1_000_000.0);
                var dropped = IsOfferer ? Interlocked.Read(ref _framesDroppedBackpressure) : _reassembler.DroppedIncompleteFrames;

                snapshot = new SessionMetrics(
                    _lastMeasuredRttMs,
                    fps,
                    mbps,
                    _lastResolution,
                    _transportPath,
                    dropped,
                    _encodeSamples > 0 ? Math.Round(_lastEncodeMs, 1) : null,
                    perf.CpuPercent,
                    perf.WorkingSetMb,
                    Math.Round(BufferedAmountBytes / 1024.0, 1));

                _framesInWindow = 0;
                _bytesInWindow = 0;
                _encodeMsAccum = 0;
                _encodeSamples = 0;
                _rateWindow.Restart();
            }
        }

        if (snapshot is not null)
        {
            OnMetricsMeasured?.Invoke(snapshot);
        }
    }

    private void UpdateTransportHint(RTCIceCandidateType candidateType)
    {
        var candidatePath = candidateType switch
        {
            RTCIceCandidateType.relay => TransportPath.TurnRelay,
            RTCIceCandidateType.srflx or RTCIceCandidateType.prflx => TransportPath.StunAssisted,
            _ => TransportPath.DirectP2P
        };

        if (candidatePath > _transportPath)
        {
            _transportPath = candidatePath;
        }
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        try
        {
            _screenChannel?.close();
            _telemetryChannel?.close();
            _peerConnection.Close("Session ended");
            _peerConnection.Dispose();
        }
        catch
        {
            // Ignore shutdown disposal errors.
        }
    }
}
