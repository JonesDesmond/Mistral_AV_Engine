using System.Windows;
using System.Windows.Controls;
using Wpf.Ui.Controls;

namespace AegisAV.App.Controls;

/// <summary>
/// A large clickable card (icon, title, description, chevron) used for the main actions.
/// Has its own complete template so it always looks like a button: border, hover, press
/// and keyboard-focus states.
/// </summary>
public class Tile : System.Windows.Controls.Button
{
    public static readonly DependencyProperty SymbolProperty =
        DependencyProperty.Register(nameof(Symbol), typeof(SymbolRegular), typeof(Tile), new PropertyMetadata(SymbolRegular.Shield24));

    public static readonly DependencyProperty TitleProperty =
        DependencyProperty.Register(nameof(Title), typeof(string), typeof(Tile), new PropertyMetadata(string.Empty));

    public static readonly DependencyProperty DescriptionProperty =
        DependencyProperty.Register(nameof(Description), typeof(string), typeof(Tile), new PropertyMetadata(string.Empty));

    public static readonly DependencyProperty IsPrimaryProperty =
        DependencyProperty.Register(nameof(IsPrimary), typeof(bool), typeof(Tile), new PropertyMetadata(false));

    public Tile()
    {
        SetResourceReference(StyleProperty, typeof(Tile));
    }

    public SymbolRegular Symbol
    {
        get => (SymbolRegular)GetValue(SymbolProperty);
        set => SetValue(SymbolProperty, value);
    }

    public string Title
    {
        get => (string)GetValue(TitleProperty);
        set => SetValue(TitleProperty, value);
    }

    public string Description
    {
        get => (string)GetValue(DescriptionProperty);
        set => SetValue(DescriptionProperty, value);
    }

    /// <summary>Highlights the recommended action (filled accent icon).</summary>
    public bool IsPrimary
    {
        get => (bool)GetValue(IsPrimaryProperty);
        set => SetValue(IsPrimaryProperty, value);
    }

    protected override System.Windows.Automation.Peers.AutomationPeer OnCreateAutomationPeer() =>
        new System.Windows.Automation.Peers.ButtonAutomationPeer(this);
}
