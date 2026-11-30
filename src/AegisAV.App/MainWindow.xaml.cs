using System.ComponentModel;
using AegisAV.App.ViewModels;
using Wpf.Ui.Controls;

namespace AegisAV.App;

public partial class MainWindow : FluentWindow
{
    private bool _allowClose;

    public MainWindow(MainViewModel viewModel)
    {
        InitializeComponent();
        ViewModel = viewModel;
        DataContext = viewModel;
    }

    public MainViewModel ViewModel { get; }

    /// <summary>Raised when the window is hidden to the tray instead of closing.</summary>
    public event Action? HiddenToTray;

    protected override void OnClosing(CancelEventArgs e)
    {
        if (!_allowClose)
        {
            // keep protecting from the tray; the tray menu has "Exit AegisAV"
            e.Cancel = true;
            Hide();
            HiddenToTray?.Invoke();
            return;
        }
        base.OnClosing(e);
    }

    public void CloseForReal()
    {
        _allowClose = true;
        Close();
    }
}
