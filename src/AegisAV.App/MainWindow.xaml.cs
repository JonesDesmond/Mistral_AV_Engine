using System.ComponentModel;
using System.Windows;
using AegisAV.App.ViewModels;
using AegisAV.Shared.Models;
using WpfApplication = System.Windows.Application;

namespace AegisAV.App;

public partial class MainWindow : Window
{
    private readonly MainViewModel _viewModel;
    private bool _forceExit;

    public MainViewModel ViewModel => _viewModel;

    public MainWindow()
    {
        InitializeComponent();
        _viewModel = new MainViewModel();
        DataContext = _viewModel;
        _viewModel.ThreatDetected += OnThreatDetected;
    }

    private void OnThreatDetected(ThreatInfo threat)
    {
        Dispatcher.Invoke(() =>
            ((App)WpfApplication.Current).NotifyThreat(
                "AegisAV blocked a threat",
                $"{threat.ThreatName}\n{threat.FilePath}"));
    }

    protected override void OnClosing(CancelEventArgs e)
    {
        if (!_forceExit)
        {
            e.Cancel = true;
            Hide();
            return;
        }
        base.OnClosing(e);
    }

    public void ForceExit()
    {
        _forceExit = true;
        Close();
    }
}
