using System.ComponentModel;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Input.Platform;
using Avalonia.Interactivity;
using Avalonia.Platform;
using Avalonia.Platform.Storage;
using Avalonia.Threading;
using Avalonia.VisualTree;
using BrovanGUI.Models;
using BrovanGUI.ViewModels;

namespace BrovanGUI.Views
{
    public partial class MainWindow : Window
    {
        private const double MinPageHeight = 240;
        private const double NarrowWidth = 1000;

        private readonly MainViewModel ViewModel;
        private StarCard? Card;
        private bool CloseConfirmed;
        private double GripStartY;
        private double GripStartHeight;

        public MainWindow(string? LaunchProfile)
        {
            InitializeComponent();

            if (OperatingSystem.IsWindows())
            {
                ExtendClientAreaToDecorationsHint = true;
                ExtendClientAreaTitleBarHeightHint = 40;
                ContentHost.Margin = new Thickness(0, 40, 0, 0);
            }
            else
            {
                ContentHost.Margin = new Thickness(0, 8, 0, 0);
            }

            ViewModel = new MainViewModel(new Dialogs(this), LaunchProfile);
            DataContext = ViewModel;
            ViewModel.Output.PropertyChanged += OutputPropertyChanged;

            AddHandler(DragDrop.DragEnterEvent, DragOver);
            AddHandler(DragDrop.DragOverEvent, DragOver);
            AddHandler(DragDrop.DragLeaveEvent, (_, _) => ViewModel.FileOffered = false);
            AddHandler(DragDrop.DropEvent, Drop);
            ProfileList.DoubleTapped += ProfileDoubleTapped;
            AddHandler(KeyDownEvent, ShortcutKeyDown, RoutingStrategies.Tunnel);
            ContentHost.SizeChanged += (_, _) => OutputPane.MaxHeight = OutputLimit();
            SizeChanged += (_, _) =>
            {
                bool Narrow = Bounds.Width < NarrowWidth;
                Classes.Set("narrow", Narrow);
                Sidebar.Width = Narrow ? 216 : 256;
            };

            DispatcherTimer InstalledPoll = new() { Interval = TimeSpan.FromSeconds(2) };
            InstalledPoll.Tick += (_, _) => _ = ViewModel.SampleInstalledCatalog(IsVisible && WindowState != WindowState.Minimized);
            Opened += (_, _) =>
            {
                BrovanHost.EnterEfficiencyMode();
                InstalledPoll.Start();
                _ = ViewModel.SampleInstalledCatalog(true, true);
            };
            Activated += (_, _) => _ = ViewModel.SampleInstalledCatalog(IsVisible && WindowState != WindowState.Minimized, true);
            // Activated comes before IsActive is set.
            PropertyChanged += (_, Event) =>
            {
                if (Event.Property == IsActiveProperty)
                    OfferCard();
            };
            ViewModel.AllEnded += OfferCard;
            ViewModel.Started += () => Card?.Leave();
            ViewModel.PropertyChanged += (_, Event) =>
            {
                if (Event.PropertyName == nameof(MainViewModel.Companion) && !ViewModel.Companion)
                    Card?.Leave();
            };
            KeyDown += (_, Event) =>
            {
                if (Event.Key != Key.Escape || Card == null)
                    return;

                Card.Refuse();
                Event.Handled = true;
            };
            Closed += (_, _) =>
            {
                InstalledPoll.Stop();
                _ = ViewModel.SampleInstalledCatalog(false);
            };
            Closing += (_, Event) =>
            {
                if (!CloseConfirmed && Event.CloseReason == WindowCloseReason.WindowClosing && ViewModel.HasRunning)
                {
                    Event.Cancel = true;
                    CloseMessage.Text = ViewModel.StopWarning();
                    SetCloseOverlay(true);
                    CancelCloseButton.Focus();
                    return;
                }

                ViewModel.StopAll();
                ViewModel.SaveNow();
            };
        }

        private void OfferCard()
        {
            if (Card != null || !IsActive || CloseOverlay.IsVisible || ViewModel.TakeCard() is not Season Season)
                return;

            StarCard Shown = new StarCard(Season) { Margin = new Thickness(0, 0, 21, 21) };
            Card = Shown;
            Shown.Starred += ViewModel.GiveStar;
            Shown.Refused += ViewModel.RefuseStar;
            Shown.Finished += () =>
            {
                CardHost.Children.Remove(Shown);
                Card = null;
            };
            CardHost.Children.Add(Shown);
        }

        private void OutputPropertyChanged(object? Sender, PropertyChangedEventArgs Event)
        {
            if (Event.PropertyName == nameof(OutputViewModel.IsOpen) && ViewModel.Output.IsOpen)
                Dispatcher.UIThread.Post(Log.ScrollToEnd, DispatcherPriority.Background);
        }

        private void ProfileDoubleTapped(object? Sender, TappedEventArgs Event)
        {
            if (Event.Source is Visual Source && Source.FindAncestorOfType<ListBoxItem>(true)?.DataContext is ProfileViewModel Profile
                && Profile.LaunchCommand.CanExecute(null))
                Profile.LaunchCommand.Execute(null);
        }

        private void CancelCloseClick(object? Sender, RoutedEventArgs Event)
        {
            SetCloseOverlay(false);
        }

        private void ShortcutKeyDown(object? Sender, KeyEventArgs Event)
        {
            if (CloseOverlay.IsVisible)
                return;

            bool Control = Event.KeyModifiers == KeyModifiers.Control;
            ProfileViewModel? Profile = ViewModel.IsProfilePage ? ViewModel.SelectedProfile : null;

            if ((Control && Event.Key == Key.Enter || Event.KeyModifiers == KeyModifiers.None && Event.Key == Key.F5)
                && Profile != null && Profile.CanLaunch && Profile.LaunchCommand.CanExecute(null))
                Profile.LaunchCommand.Execute(null);
            else if (Event.KeyModifiers == KeyModifiers.Shift && Event.Key == Key.F5 && Profile != null && Profile.IsRunning)
                Profile.StopCommand.Execute(null);
            else if (Control && Event.Key == Key.N)
                ViewModel.AddProfileCommand.Execute(null);
            else if (Control && Event.Key == Key.F && ViewModel.HasProfiles)
            {
                ViewModel.FilterOpen = true;
                Dispatcher.UIThread.Post(() => FilterBox.Focus(NavigationMethod.Tab), DispatcherPriority.Loaded);
            }
            else if (Control && Event.Key == Key.Oem3)
                ViewModel.Output.ToggleCommand.Execute(null);
            else
                return;

            Event.Handled = true;
        }

        private void FilterKeyDown(object? Sender, KeyEventArgs Event)
        {
            if (Event.Key == Key.Escape)
            {
                ViewModel.ClearFilterCommand.Execute(null);
                ProfileList.Focus(NavigationMethod.Tab);
                Event.Handled = true;
            }
            else if (Event.Key == Key.Down && ViewModel.HasVisibleProfiles)
            {
                ProfileList.Focus(NavigationMethod.Tab);
                Event.Handled = true;
            }
        }

        private void CloseOverlayKeyDown(object? Sender, KeyEventArgs Event)
        {
            if (Event.Key != Key.Escape)
                return;

            SetCloseOverlay(false);
            Event.Handled = true;
        }

        private void SetCloseOverlay(bool Visible)
        {
            CloseOverlay.IsVisible = Visible;
            Sidebar.IsEnabled = !Visible;
            ContentHost.IsEnabled = !Visible;
        }

        private void ConfirmCloseClick(object? Sender, RoutedEventArgs Event)
        {
            CloseConfirmed = true;
            Close();
        }

        private async void CopyOutputClick(object? Sender, RoutedEventArgs Event)
        {
            await CopyAsync(Log.SelectedText ?? Log.AllText);
        }

        private void LogKeyDown(object? Sender, KeyEventArgs Event)
        {
            if (Event.Key != Key.C || !Event.KeyModifiers.HasFlag(KeyModifiers.Control))
                return;

            string? Text = Log.SelectedText;
            if (Text != null)
                _ = CopyAsync(Text);

            Event.Handled = true;
        }

        private async Task CopyAsync(string Text)
        {
            try
            {
                if (Clipboard != null)
                    await Clipboard.SetTextAsync(Text);
            }
            catch (Exception Error)
            {
                ViewModel.ReportProblem("Could not copy the output: " + Error.Message);
            }
        }

        private void InputKeyDown(object? Sender, KeyEventArgs Event)
        {
            if (Event.Key == Key.Enter)
            {
                ViewModel.Output.SubmitInput();
                Event.Handled = true;
            }
        }

        private void GripPressed(object? Sender, PointerPressedEventArgs Event)
        {
            if (!Event.GetCurrentPoint(this).Properties.IsLeftButtonPressed)
                return;

            GripStartY = Event.GetPosition(this).Y;
            GripStartHeight = OutputPane.Bounds.Height;
            Event.Pointer.Capture(OutputGrip);
            Event.Handled = true;
        }

        private void GripMoved(object? Sender, PointerEventArgs Event)
        {
            if (Event.Pointer.Captured != OutputGrip)
                return;

            double Wanted = GripStartHeight - (Event.GetPosition(this).Y - GripStartY);
            ViewModel.Output.Height = Math.Round(Math.Min(Wanted, OutputLimit()));
        }

        private double OutputLimit()
        {
            return Math.Max(OutputViewModel.MinHeight, ContentHost.Bounds.Height - MinPageHeight);
        }

        private void GripReleased(object? Sender, PointerReleasedEventArgs Event)
        {
            Event.Pointer.Capture(null);
        }

        private void GripCaptureLost(object? Sender, PointerCaptureLostEventArgs Event)
        {
            ViewModel.Output.SaveLayout();
        }

        private void DragOver(object? Sender, DragEventArgs Event)
        {
            ViewModel.FileOffered = Event.DataTransfer.Contains(DataFormat.File);
            Event.DragEffects = ViewModel.FileOffered ? DragDropEffects.Copy : DragDropEffects.None;
        }

        private void Drop(object? Sender, DragEventArgs Event)
        {
            ViewModel.FileOffered = false;
            IStorageItem[]? Items = Event.DataTransfer.TryGetFiles();
            if (Items == null)
                return;

            if (Event.Source is Visual Source && Source.FindAncestorOfType<TextBox>(true) is TextBox Box)
            {
                string? First = Items.Length != 0 ? Items[0].TryGetLocalPath() : null;
                if (First != null && !Box.IsReadOnly)
                    Box.SetCurrentValue(TextBox.TextProperty, First);

                return;
            }

            foreach (IStorageItem Item in Items)
            {
                string? Path = Item.TryGetLocalPath();
                if (Path != null && File.Exists(Path))
                    ViewModel.AddDroppedFile(Path);
            }
        }
    }
}
