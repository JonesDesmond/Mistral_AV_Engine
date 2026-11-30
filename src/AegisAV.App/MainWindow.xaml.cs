using System.ComponentModel;
using System.Windows;
using AegisAV.App.ViewModels;
using AegisAV.App.Views;
using Wpf.Ui.Controls;

namespace AegisAV.App;

public partial class MainWindow : FluentWindow
{
    private readonly Dictionary<object, FrameworkElement> _pages = new();
    private bool _allowClose;

    public MainWindow(MainViewModel viewModel)
    {
        InitializeComponent();
        ViewModel = viewModel;
        DataContext = viewModel;
        viewModel.PropertyChanged += (_, e) =>
        {
            if (e.PropertyName == nameof(MainViewModel.CurrentPage)) ShowPage(viewModel.CurrentPage);
        };
        ShowPage(viewModel.CurrentPage);
    }

    public MainViewModel ViewModel { get; }

    /// <summary>Raised when the window is hidden to the tray instead of closing.</summary>
    public event Action? HiddenToTray;

    /// <summary>Each page is built once and kept, so switching pages doesn't rebuild hundreds of controls.</summary>
    private void ShowPage(object page)
    {
        if (!_pages.TryGetValue(page, out var view))
        {
            view = page switch
            {
                HomeViewModel => new HomeView(),
                ScanViewModel => new ScanView(),
                QuarantineViewModel => new QuarantineView(),
                HistoryViewModel => new HistoryView(),
                SettingsViewModel => new SettingsView(),
                _ => new System.Windows.Controls.TextBlock { Text = "Unknown page" }
            };
            view.DataContext = page;
            _pages[page] = view;
        }
        PageHost.Content = view;
    }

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
