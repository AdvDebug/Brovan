using Avalonia;
using Avalonia.Controls;
using Avalonia.Interactivity;
using Avalonia.Media;
using Avalonia.Threading;
using Avalonia.VisualTree;
using BrovanGUI.ViewModels;

namespace BrovanGUI.Views
{
    public partial class ProfilePage : UserControl
    {
        private const double CompactHeight = 52;
        private const double LinksSpace = 14;

        private readonly TranslateTransform LinksShift = new TranslateTransform();

        public ProfilePage()
        {
            InitializeComponent();
            LinksView.RenderTransform = LinksShift;
            ScrollRoom.Keep(Page, CompactHeight + LinksSpace);
            ScrollRoom.Glide(Scroller);
            Links.Follow(Scroller, Body, CompactHeight);
            Scroller.ScrollChanged += (_, _) => Follow();
            SizeChanged += (_, _) => Artwork.Height = ArtworkHeight(Bounds.Width);
            DataContextChanged += (_, _) =>
            {
                MoreButton.Flyout?.Hide();
                Scroller.Offset = default;
            };
            // The output opens after a failed run and takes the lower part of the page.
            CrashCard.PropertyChanged += (_, Event) =>
            {
                if (Event.Property == ContentControl.ContentProperty && Event.NewValue != null)
                    Dispatcher.UIThread.Post(ShowCrash, DispatcherPriority.Background);
            };
        }

        internal static double ArtworkHeight(double Width) => Math.Clamp(Math.Round(Width * 0.24), 236, 320);

        private void ShowCrash()
        {
            if (CrashCard.IsEffectivelyVisible && CrashCard.TranslatePoint(default, Page) is { } At
                && At.Y + CrashCard.Bounds.Height > Scroller.Viewport.Height)
                Scroller.Offset = new Vector(0, At.Y - CompactHeight - LinksSpace);
        }

        private void Follow()
        {
            bool Past = Scroller.Offset.Y > Header.Bounds.Bottom - CompactHeight;
            Compact.IsVisible = Past;
            BackButton.IsVisible = !Past;
            LinksView.MaxHeight = Math.Max(0, Scroller.Viewport.Height - CompactHeight - 2 * LinksSpace);
            if (LinksView.TranslatePoint(default, Page) is { } At)
                LinksShift.Y = Math.Max(0, Scroller.Offset.Y + CompactHeight + LinksSpace - (At.Y - LinksShift.Y));
        }

        private void OpenFolderClick(object? Sender, RoutedEventArgs Event)
        {
            MoreButton.Flyout?.Hide();
            (DataContext as ProfileViewModel)?.OpenFolderCommand.Execute(null);
        }

        private void RepairClick(object? Sender, RoutedEventArgs Event)
        {
            MoreButton.Flyout?.Hide();
            (DataContext as ProfileViewModel)?.RepairCommand.Execute(null);
        }

        private void CloseMenu(object? Sender, RoutedEventArgs Event) => MoreButton.Flyout?.Hide();

        private void MoreClosed(object? Sender, EventArgs Event) => Ask(false);

        private void AskRemove(object? Sender, RoutedEventArgs Event)
        {
            Ask(true);
            KeepButton.Focus();
        }

        private void Ask(bool Question)
        {
            MoreRows.IsVisible = !Question;
            RemoveQuestion.IsVisible = Question;
        }

        private void LeaveClick(object? Sender, RoutedEventArgs Event)
        {
            MoreButton.Flyout?.Hide();
            (DataContext as ProfileViewModel)?.LeaveCommand.Execute(null);
        }
    }
}
