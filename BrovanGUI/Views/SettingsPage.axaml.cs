using Avalonia.Controls;
using Avalonia.Interactivity;
using BrovanGUI.ViewModels;

namespace BrovanGUI.Views
{
    public partial class SettingsPage : UserControl
    {
        public SettingsPage()
        {
            InitializeComponent();
            Links.Follow(Scroller, Body, 0);
            ScrollRoom.Keep(Body, 0);
            ScrollRoom.Glide(Scroller);
            ScrollRoom.Underline(Scroller, Bar);
        }

        private void ResetClick(object? Sender, RoutedEventArgs Event)
        {
            ResetButton.Flyout?.Hide();
            (DataContext as SettingsViewModel)?.ResetDefaultsCommand.Execute(null);
        }
    }
}
