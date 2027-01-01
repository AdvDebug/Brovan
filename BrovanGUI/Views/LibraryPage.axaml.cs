using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Interactivity;
using Avalonia.Threading;
using Avalonia.VisualTree;
using BrovanGUI.ViewModels;

namespace BrovanGUI.Views
{
    public partial class LibraryPage : UserControl
    {
        private const double SidePadding = 56;
        private const double TileGap = 16;
        private const double TileWidth = 132;
        private const int LayoutTries = 8;

        private object? Focused;
        private NavigationMethod FocusedBy;

        public LibraryPage()
        {
            InitializeComponent();
            ScrollRoom.Keep(Tiles, 0);
            ScrollRoom.Underline(Scroller, Bar);
            ScrollRoom.Glide(Scroller);
            SizeChanged += (_, _) => FitColumns();
            DataContextChanged += (_, _) => FitColumns();
            Loaded += (_, _) => ReturnToPlace();
            Scroller.ScrollChanged += (_, _) =>
            {
                if (IsLoaded && Library != null)
                    Library.LeftAt = Scroller.Offset.Y;
            };
            AddHandler(GotFocusEvent, (_, Event) =>
            {
                Focused = Event.Source is Button { DataContext: ProfileViewModel or StoreGameViewModel } Tile ? Tile.DataContext : null;
                FocusedBy = Event.NavigationMethod;
            });
            Tiles.PropertyChanged += (_, Event) =>
            {
                if (Event.Property == ItemsControl.ItemsSourceProperty && Focused is object Kept)
                    Dispatcher.UIThread.Post(() => ReturnFocus(Kept, FocusedBy), DispatcherPriority.Loaded);
            };
        }

        private LibraryViewModel? Library => DataContext as LibraryViewModel;

        private void FitColumns()
        {
            if (Library != null && Bounds.Width > 0)
                Library.Columns = (int)((Bounds.Width - SidePadding + TileGap) / (TileWidth + TileGap));
        }

        private void ReturnToPlace()
        {
            if (Library is LibraryViewModel Place)
                Return(Place, Place.LeftAt, LayoutTries);
        }

        // The height of the page is only known after a few passes, because it makes no rows that are out of view.
        private void Return(LibraryViewModel Place, double Offset, int Tries) => Dispatcher.UIThread.Post(() =>
        {
            Scroller.Offset = new Vector(0, Offset);
            if (Scroller.Offset.Y < Offset - 1 && Tries > 0)
                Return(Place, Offset, Tries - 1);
            else if (Place.Opened is object Opened)
            {
                Place.Opened = null;
                Dispatcher.UIThread.Post(() =>
                {
                    Scroller.BringIntoViewOnFocusChange = false;
                    ReturnFocus(Opened, NavigationMethod.Unspecified);
                    Scroller.BringIntoViewOnFocusChange = true;
                }, DispatcherPriority.Loaded);
            }
        }, DispatcherPriority.Loaded);

        private void ReturnFocus(object Wanted, NavigationMethod By)
        {
            if (TopLevel.GetTopLevel(this)?.FocusManager?.GetFocusedElement() == null)
                FocusTile(Wanted, By);
        }

        public void FocusSearch() => Dispatcher.UIThread.Post(() =>
        {
            SearchBox.Focus(NavigationMethod.Tab);
            SearchBox.SelectAll();
        }, DispatcherPriority.Loaded);

        private void SearchKeyDown(object? Sender, KeyEventArgs Event)
        {
            if (Event.Key == Key.Escape)
                Library?.ClearSearchCommand.Execute(null);
            else if (Event.Key != Key.Down)
                return;

            Event.Handled = true;
            Dispatcher.UIThread.Post(() => FocusTile(null, NavigationMethod.Tab), DispatcherPriority.Loaded);
        }

        private void FocusTile(object? Wanted, NavigationMethod By) =>
            Tiles.GetVisualDescendants().OfType<Button>()
                .FirstOrDefault(Item => Item.Classes.Contains("tile") && (Wanted == null || Item.DataContext == Wanted))?.Focus(By);
    }
}
