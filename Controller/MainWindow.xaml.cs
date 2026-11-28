using System.ComponentModel;
using System.Windows;
using System.Windows.Input;
using Controller.ViewModels;

namespace Controller;

/// <summary>
/// Interaction logic for MainWindow.xaml
/// </summary>
public partial class MainWindow : Window
{
    private WindowStyle _restoreWindowStyle;
    private WindowState _restoreWindowState;
    private ResizeMode _restoreResizeMode;

    public MainWindow()
    {
        InitializeComponent();
        _restoreWindowStyle = WindowStyle;
        _restoreWindowState = WindowState;
        _restoreResizeMode = ResizeMode;

        if (DataContext is ControllerViewModel vm)
        {
            vm.PropertyChanged += OnViewModelPropertyChanged;
        }

        Closed += (_, _) =>
        {
            if (DataContext is ControllerViewModel vm)
            {
                vm.PropertyChanged -= OnViewModelPropertyChanged;
                vm.Dispose();
            }
        };
    }

    private void OnViewModelPropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName != nameof(ControllerViewModel.IsFullscreen) || DataContext is not ControllerViewModel vm)
        {
            return;
        }

        ApplyFullscreenState(vm.IsFullscreen);
    }

    private void ApplyFullscreenState(bool fullscreen)
    {
        if (fullscreen)
        {
            _restoreWindowStyle = WindowStyle;
            _restoreWindowState = WindowState;
            _restoreResizeMode = ResizeMode;

            WindowStyle = WindowStyle.None;
            ResizeMode = ResizeMode.NoResize;
            WindowState = WindowState.Maximized;
        }
        else
        {
            WindowStyle = _restoreWindowStyle;
            ResizeMode = _restoreResizeMode;
            WindowState = _restoreWindowState;
        }
    }

    private void SandboxCanvas_MouseMove(object sender, MouseEventArgs e)
    {
        if (DataContext is ControllerViewModel vm && sender is IInputElement element)
        {
            var pt = e.GetPosition(element);
            vm.RecordSandboxPointerMove(Math.Clamp(pt.X, 4, 304), Math.Clamp(pt.Y, 20, 82));
        }
    }

    private void SandboxCanvas_MouseLeftButtonDown(object sender, MouseButtonEventArgs e)
    {
        if (sender is UIElement ui)
        {
            ui.Focus();
        }

        if (DataContext is ControllerViewModel vm && sender is IInputElement element)
        {
            var pt = e.GetPosition(element);
            vm.RecordSandboxClick(Math.Clamp(pt.X, 4, 304), Math.Clamp(pt.Y, 20, 82));
        }
    }

    private void SandboxCanvas_KeyDown(object sender, KeyEventArgs e)
    {
        if (DataContext is ControllerViewModel vm)
        {
            vm.RecordSandboxKey(e.Key.ToString());
        }
    }
}
