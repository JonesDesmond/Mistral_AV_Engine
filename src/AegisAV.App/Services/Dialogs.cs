using Wpf.Ui.Controls;

namespace AegisAV.App.Services;

/// <summary>Fluent-styled message boxes.</summary>
public static class Dialogs
{
    public static async Task<bool> ConfirmAsync(string title, string message, string confirmText, bool dangerous = false, string cancelText = "Cancel")
    {
        var box = new Wpf.Ui.Controls.MessageBox
        {
            Title = title,
            Content = new System.Windows.Controls.TextBlock
            {
                Text = message,
                TextWrapping = System.Windows.TextWrapping.Wrap,
                MaxWidth = 420
            },
            PrimaryButtonText = confirmText,
            PrimaryButtonAppearance = dangerous ? ControlAppearance.Danger : ControlAppearance.Primary,
            CloseButtonText = cancelText,
            Owner = System.Windows.Application.Current?.MainWindow is { IsVisible: true } w ? w : null
        };
        var result = await box.ShowDialogAsync();
        return result == Wpf.Ui.Controls.MessageBoxResult.Primary;
    }

    public static async Task InfoAsync(string title, string message)
    {
        var box = new Wpf.Ui.Controls.MessageBox
        {
            Title = title,
            Content = new System.Windows.Controls.TextBlock
            {
                Text = message,
                TextWrapping = System.Windows.TextWrapping.Wrap,
                MaxWidth = 420
            },
            CloseButtonText = "OK",
            Owner = System.Windows.Application.Current?.MainWindow is { IsVisible: true } w ? w : null
        };
        await box.ShowDialogAsync();
    }
}
