using System.Windows;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using Controller.ViewModels;
using Host.ViewModels;

namespace Tests;

public sealed class WpfUiRenderingAndNavigationTests
{
    private static readonly object AppInitLock = new();

    [Fact]
    public void HostMainWindow_RendersDarkBackground_AndDisplaysOnlySelectedPage()
    {
        RunOnStaThread(() =>
        {
            EnsureAppResources("RemoteDesktop.Host");

            var window = new Host.MainWindow
            {
                WindowStartupLocation = WindowStartupLocation.Manual,
                Left = -10000,
                Top = -10000,
                ShowInTaskbar = false
            };

            try
            {
                window.Show();
                var vm = Assert.IsType<HostViewModel>(window.DataContext);

                // Verify dark window background (#0B0F19), never white (#FFFFFF).
                var bgBrush = Assert.IsType<SolidColorBrush>(window.Background);
                Assert.Equal(Color.FromRgb(0x0B, 0x0F, 0x19), bgBrush.Color);

                var pages = new FrameworkElement[]
                {
                    Assert.IsAssignableFrom<FrameworkElement>(window.FindName("PageSession")),
                    Assert.IsAssignableFrom<FrameworkElement>(window.FindName("PageDevices")),
                    Assert.IsAssignableFrom<FrameworkElement>(window.FindName("PageDiagnostics")),
                    Assert.IsAssignableFrom<FrameworkElement>(window.FindName("PageQuality")),
                    Assert.IsAssignableFrom<FrameworkElement>(window.FindName("PageActivity"))
                };

                var tabNames = new[] { "Session", "Devices", "Diagnostics", "Quality", "Activity" };

                foreach (var (tab, expectedIndex) in tabNames.Select((t, i) => (t, i)))
                {
                    vm.SelectedNavTab = tab;
                    window.UpdateLayout();

                    var visibleCount = pages.Count(p => p.Visibility == Visibility.Visible);
                    Assert.Equal(1, visibleCount);

                    for (var i = 0; i < pages.Length; i++)
                    {
                        var expectedVis = i == expectedIndex ? Visibility.Visible : Visibility.Collapsed;
                        Assert.Equal(expectedVis, pages[i].Visibility);
                    }

                    // Activity Log (index 4) must ONLY be visible when Activity is selected.
                    Assert.Equal(tab == "Activity", pages[4].Visibility == Visibility.Visible);
                    Assert.True(pages[expectedIndex].ActualWidth > 400);
                    Assert.True(pages[expectedIndex].ActualHeight > 250);
                }

                // Verify actual rendered pixel color in main workspace margin (#0B0F19) and banner are dark, not white.
                vm.SelectedNavTab = "Session";
                window.UpdateLayout();
                var marginPixel = SampleRenderedPixel(window, 260, 40);
                Assert.True(marginPixel.R < 30 && marginPixel.G < 35 && marginPixel.B < 45,
                    $"Expected dark #0B0F19 workspace background pixel, got RGB({marginPixel.R},{marginPixel.G},{marginPixel.B}).");

                // Verify minimum and maximized sizes maintain visible active page without collapsing.
                window.Width = window.MinWidth;
                window.Height = window.MinHeight;
                window.UpdateLayout();
                Assert.True(pages[0].ActualWidth > 400 && pages[0].ActualHeight > 200);

                window.WindowState = WindowState.Maximized;
                window.UpdateLayout();
                Assert.True(pages[0].ActualWidth > 600 && pages[0].ActualHeight > 300);
            }
            finally
            {
                window.Close();
            }
        });
    }

    [Fact]
    public void ControllerMainWindow_RendersDarkBackground_ShowsDisconnectedPlaceholder_AndOnePageAtATime()
    {
        RunOnStaThread(() =>
        {
            EnsureAppResources("RemoteDesktop.Controller");

            var window = new Controller.MainWindow
            {
                WindowStartupLocation = WindowStartupLocation.Manual,
                Left = -10000,
                Top = -10000,
                ShowInTaskbar = false
            };

            try
            {
                window.Show();
                var vm = Assert.IsType<ControllerViewModel>(window.DataContext);

                var bgBrush = Assert.IsType<SolidColorBrush>(window.Background);
                Assert.Equal(Color.FromRgb(0x0B, 0x0F, 0x19), bgBrush.Color);

                var pages = new FrameworkElement[]
                {
                    Assert.IsAssignableFrom<FrameworkElement>(window.FindName("PageViewer")),
                    Assert.IsAssignableFrom<FrameworkElement>(window.FindName("PageDevices")),
                    Assert.IsAssignableFrom<FrameworkElement>(window.FindName("PageDiagnostics")),
                    Assert.IsAssignableFrom<FrameworkElement>(window.FindName("PageSettings")),
                    Assert.IsAssignableFrom<FrameworkElement>(window.FindName("PageActivity"))
                };

                var tabNames = new[] { "Viewer", "Devices", "Diagnostics", "Settings", "Activity" };

                foreach (var (tab, expectedIndex) in tabNames.Select((t, i) => (t, i)))
                {
                    vm.SelectedNavTab = tab;
                    window.UpdateLayout();

                    var visibleCount = pages.Count(p => p.Visibility == Visibility.Visible);
                    Assert.Equal(1, visibleCount);

                    for (var i = 0; i < pages.Length; i++)
                    {
                        var expectedVis = i == expectedIndex ? Visibility.Visible : Visibility.Collapsed;
                        Assert.Equal(expectedVis, pages[i].Visibility);
                    }

                    Assert.Equal(tab == "Activity", pages[4].Visibility == Visibility.Visible);
                    Assert.True(pages[expectedIndex].ActualWidth > 400);
                    Assert.True(pages[expectedIndex].ActualHeight > 250);
                }

                // Remote Viewer shows distinct disconnected state initially.
                vm.SelectedNavTab = "Viewer";
                window.UpdateLayout();
                Assert.False(vm.HasRemoteFrame);

                var pixel = SampleRenderedPixel(window, 700, 500);
                Assert.True(pixel.R < 45 && pixel.G < 50 && pixel.B < 65,
                    $"Expected dark rendered Remote Viewer background pixel, got RGB({pixel.R},{pixel.G},{pixel.B}).");

                // Minimum and maximized sizing keep Remote Viewer visible and cleanly sized.
                window.Width = window.MinWidth;
                window.Height = window.MinHeight;
                window.UpdateLayout();
                Assert.True(pages[0].ActualWidth > 400 && pages[0].ActualHeight > 200);

                window.WindowState = WindowState.Maximized;
                window.UpdateLayout();
                Assert.True(pages[0].ActualWidth > 600 && pages[0].ActualHeight > 300);
            }
            finally
            {
                window.Close();
            }
        });
    }

    private static void EnsureAppResources(string assemblyName)
    {
        lock (AppInitLock)
        {
            if (Application.Current is null)
            {
                _ = new Application { ShutdownMode = ShutdownMode.OnExplicitShutdown };
            }

            var uri = new Uri($"pack://application:,,,/{assemblyName};component/Themes/DarkTheme.xaml", UriKind.Absolute);
            Application.Current!.Resources.MergedDictionaries.Clear();
            Application.Current.Resources.MergedDictionaries.Add(new ResourceDictionary { Source = uri });
        }
    }

    private static Color SampleRenderedPixel(Window window, int x, int y)
    {
        var width = Math.Max(1, (int)window.ActualWidth);
        var height = Math.Max(1, (int)window.ActualHeight);
        var rtb = new RenderTargetBitmap(width, height, 96, 96, PixelFormats.Pbgra32);
        rtb.Render(window);

        var px = Math.Clamp(x, 0, width - 1);
        var py = Math.Clamp(y, 0, height - 1);
        var bytes = new byte[4];
        rtb.CopyPixels(new Int32Rect(px, py, 1, 1), bytes, 4, 0);
        return Color.FromArgb(bytes[3], bytes[2], bytes[1], bytes[0]);
    }

    private static void RunOnStaThread(Action action)
    {
        Exception? captured = null;
        var thread = new Thread(() =>
        {
            try
            {
                action();
            }
            catch (Exception ex)
            {
                captured = ex;
            }
        });
        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        thread.Join();

        if (captured is not null)
        {
            throw new AggregateException("STA WPF UI test failed.", captured);
        }
    }
}
