using System.Windows;
using Host.ViewModels;

namespace Host;

/// <summary>
/// Interaction logic for MainWindow.xaml
/// </summary>
public partial class MainWindow : Window
{
    public MainWindow()
    {
        InitializeComponent();
        Closed += (_, _) =>
        {
            if (DataContext is HostViewModel vm)
            {
                vm.Dispose();
            }
        };
    }
}
