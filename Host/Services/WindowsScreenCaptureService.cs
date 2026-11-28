using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Media.Imaging;

namespace Host.Services;

public sealed record CapturedScreenFrame(byte[] JpegBytes, int Width, int Height, double EncodeMs);

/// <summary>
/// Captures the Host Windows desktop via GDI BitBlt (respecting OS protected-content flags and
/// UAC secure desktop boundaries) and encodes frames to JPEG using WPF imaging codecs.
/// </summary>
public static class WindowsScreenCaptureService
{
    private const int SM_CXSCREEN = 0;
    private const int SM_CYSCREEN = 1;
    private const uint SRCCOPY = 0x00CC0020;
    private const uint CAPTUREBLT = 0x40000000;

    public static CapturedScreenFrame? CapturePrimaryScreenJpeg(int resolutionScalePercent, int jpegQuality, out string? errorMessage)
    {
        var sw = Stopwatch.StartNew();
        errorMessage = null;
        var width = GetSystemMetrics(SM_CXSCREEN);
        var height = GetSystemMetrics(SM_CYSCREEN);
        if (width <= 0 || height <= 0)
        {
            errorMessage = "No active display output detected.";
            return null;
        }

        IntPtr screenDc = IntPtr.Zero;
        IntPtr memDc = IntPtr.Zero;
        IntPtr bitmap = IntPtr.Zero;
        IntPtr oldObj = IntPtr.Zero;

        try
        {
            screenDc = GetDC(IntPtr.Zero);
            if (screenDc == IntPtr.Zero)
            {
                errorMessage = "Screen capture paused: desktop DC unavailable (lock screen or UAC secure desktop).";
                return null;
            }

            memDc = CreateCompatibleDC(screenDc);
            if (memDc == IntPtr.Zero)
            {
                errorMessage = "Failed to allocate compatible memory DC for screen capture.";
                return null;
            }

            bitmap = CreateCompatibleBitmap(screenDc, width, height);
            if (bitmap == IntPtr.Zero)
            {
                errorMessage = "Failed to allocate compatible bitmap for screen capture.";
                return null;
            }

            oldObj = SelectObject(memDc, bitmap);
            if (!BitBlt(memDc, 0, 0, width, height, screenDc, 0, 0, SRCCOPY | CAPTUREBLT))
            {
                var win32Err = Marshal.GetLastWin32Error();
                errorMessage = win32Err == 5
                    ? "Screen capture paused: Windows security boundary, UAC prompt, or locked desktop active (Win32 error 5)."
                    : $"Screen capture paused: BitBlt unavailable (Win32 error {win32Err}).";
                return null;
            }

            var source = Imaging.CreateBitmapSourceFromHBitmap(
                bitmap,
                IntPtr.Zero,
                Int32Rect.Empty,
                BitmapSizeOptions.FromEmptyOptions());

            var scale = Math.Clamp(resolutionScalePercent, 50, 100) / 100.0;
            BitmapSource outputSource = source;
            var outWidth = width;
            var outHeight = height;

            if (scale < 0.99)
            {
                outWidth = Math.Max(1, (int)Math.Round(width * scale));
                outHeight = Math.Max(1, (int)Math.Round(height * scale));
                var scaled = new TransformedBitmap(source, new ScaleTransform(scale, scale));
                scaled.Freeze();
                outputSource = scaled;
            }
            else
            {
                source.Freeze();
            }

            var encoder = new JpegBitmapEncoder
            {
                QualityLevel = Math.Clamp(jpegQuality, 35, 92)
            };
            encoder.Frames.Add(BitmapFrame.Create(outputSource));

            using var ms = new MemoryStream();
            encoder.Save(ms);
            sw.Stop();
            return new CapturedScreenFrame(ms.ToArray(), outWidth, outHeight, Math.Round(sw.Elapsed.TotalMilliseconds, 1));
        }
        catch (Exception ex)
        {
            errorMessage = $"Screen capture error: {ex.Message}";
            return null;
        }
        finally
        {
            if (oldObj != IntPtr.Zero && memDc != IntPtr.Zero)
            {
                SelectObject(memDc, oldObj);
            }

            if (bitmap != IntPtr.Zero)
            {
                DeleteObject(bitmap);
            }

            if (memDc != IntPtr.Zero)
            {
                DeleteDC(memDc);
            }

            if (screenDc != IntPtr.Zero)
            {
                ReleaseDC(IntPtr.Zero, screenDc);
            }
        }
    }

    [DllImport("user32.dll")]
    private static extern int GetSystemMetrics(int nIndex);

    [DllImport("user32.dll")]
    private static extern IntPtr GetDC(IntPtr hWnd);

    [DllImport("user32.dll")]
    private static extern int ReleaseDC(IntPtr hWnd, IntPtr hDC);

    [DllImport("gdi32.dll")]
    private static extern IntPtr CreateCompatibleDC(IntPtr hdc);

    [DllImport("gdi32.dll")]
    private static extern bool DeleteDC(IntPtr hdc);

    [DllImport("gdi32.dll")]
    private static extern IntPtr CreateCompatibleBitmap(IntPtr hdc, int nWidth, int nHeight);

    [DllImport("gdi32.dll")]
    private static extern IntPtr SelectObject(IntPtr hdc, IntPtr hgdiobj);

    [DllImport("gdi32.dll")]
    private static extern bool DeleteObject(IntPtr hObject);

    [DllImport("gdi32.dll", SetLastError = true)]
    private static extern bool BitBlt(
        IntPtr hdcDest,
        int nXDest,
        int nYDest,
        int nWidth,
        int nHeight,
        IntPtr hdcSrc,
        int nXSrc,
        int nYSrc,
        uint dwRop);
}
