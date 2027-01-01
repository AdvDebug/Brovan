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
        private const double NarrowWidth = 1100;
        private const double SmallWidth = 960;
        private const double FrameHeight = 40;
        private static readonly TimeSpan LeaveLimit = TimeSpan.FromSeconds(10);

        private readonly MainViewModel ViewModel;
        private StarCard? Card;
        private bool CloseConfirmed;
        private bool StoresLeft;
        private double GripStartY;
        private double GripStartHeight;

        public MainWindow(string? LaunchProfile)
        {
            InitializeComponent();

            if (OperatingSystem.IsWindows())
            {
                ExtendClientAreaToDecorationsHint = true;
                ExtendClientAreaTitleBarHeightHint = 52;
                Classes.Add("captions");
            }

            FitScreen();
            ViewModel = new MainViewModel(new Dialogs(this), LaunchProfile);
            DataContext = ViewModel;
            ViewModel.Output.PropertyChanged += OutputPropertyChanged;

            AddHandler(DragDrop.DragEnterEvent, DragOver);
            AddHandler(DragDrop.DragOverEvent, DragOver);
            AddHandler(DragDrop.DragLeaveEvent, (_, _) => ViewModel.FileOffered = false);
            AddHandler(DragDrop.DropEvent, Drop);
            RecentList.DoubleTapped += ProfileDoubleTapped;
            AddHandler(KeyDownEvent, ShortcutKeyDown, RoutingStrategies.Tunnel);
            ContentHost.SizeChanged += (_, _) => OutputPane.MaxHeight = OutputLimit();
            FitWidth();

            DispatcherTimer InstalledPoll = new() { Interval = TimeSpan.FromSeconds(2) };
            InstalledPoll.Tick += (_, _) => _ = ViewModel.SampleInstalledCatalog(IsVisible && WindowState != WindowState.Minimized);
            Opened += (_, _) =>
            {
                BrovanHost.SetInFront(IsActive);
                InstalledPoll.Start();
                _ = ViewModel.SampleInstalledCatalog(true, true);
            };
            Activated += (_, _) =>
            {
                if (ViewModel.Stores.Select(Store => Store.SignIn).OfType<EpicSignInViewModel>().FirstOrDefault() is EpicSignInViewModel Waiting)
                    _ = OfferCopied(Waiting);
                ViewModel.RefreshPrograms();
                _ = ViewModel.SampleInstalledCatalog(IsVisible && WindowState != WindowState.Minimized, true);
            };
            // Activated comes before IsActive is set.
            PropertyChanged += (_, Event) =>
            {
                if (Event.Property == IsActiveProperty)
                {
                    BrovanHost.SetInFront(IsActive);
                    OfferCard();
                }
                else if (Event.Property == ClientSizeProperty)
                    FitWidth();
            };
            ViewModel.AllEnded += OfferCard;
            ViewModel.Started += () => Card?.Leave();
            ViewModel.PropertyChanged += (_, Event) =>
            {
                if (Event.PropertyName == nameof(MainViewModel.Companion) && !ViewModel.Companion)
                    Card?.Leave();
                if (Event.PropertyName == nameof(MainViewModel.PackagePromptVisible))
                {
                    SetCovered(ViewModel.PackagePromptVisible);
                    if (ViewModel.PackagePromptVisible)
                        Dispatcher.UIThread.Post(() => CancelPackageButton.Focus(), DispatcherPriority.Loaded);
                }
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
                    ViewModel.CancelPackageCommand.Execute(null);
                    CloseMessage.Text = ViewModel.StopWarning();
                    SetCloseOverlay(true);
                    CancelCloseButton.Focus();
                    return;
                }

                if (!StoresLeft && Event.CloseReason == WindowCloseReason.WindowClosing && (ViewModel.Accounts.IsBusy || ViewModel.Downloads.IsDownloading))
                {
                    Event.Cancel = true;
                    CloseConfirmed = true;
                    _ = LeaveStores();
                    return;
                }

                ViewModel.StopAll();
                ViewModel.SaveNow();
            };
        }

        // A store can have retired the kept sign-in already, and the new one is in the answer that is still open.
        private async Task LeaveStores()
        {
            Hide();
            LauncherInstance.Leave();
            await ViewModel.Accounts.Leave(LeaveLimit);
            StoresLeft = true;
            Close();
        }

        private async Task OfferCopied(EpicSignInViewModel Waiting)
        {
            try
            {
                if (Clipboard != null && await Clipboard.TryGetTextAsync() is string Copied)
                    Waiting.Offer(Copied);
            }
            catch (Exception)
            {
                // The box takes the code too, so a clipboard that does not open is no error.
            }
        }

        public void ComeBack(string Profile)
        {
            Show();
            if (WindowState == WindowState.Minimized)
                WindowState = WindowState.Normal;
            Activate();
            if (Profile.Length != 0 && !IsAsking)
                ViewModel.LaunchNamed(Profile);
        }

        // Not from SizeChanged. It comes in the middle of the layout, and the parts that are placed already stay there.
        private void FitWidth()
        {
            bool Narrow = ClientSize.Width < NarrowWidth;
            Classes.Set("narrow", Narrow);
            Classes.Set("small", ClientSize.Width < SmallWidth);
            Sidebar.Width = Narrow ? 184 : 212;
        }

        // 900 by 600 is larger than a small laptop screen at 150 percent.
        private void FitScreen()
        {
            if (Screens.Primary is not Screen Main)
                return;

            Size Room = Main.WorkingArea.Size.ToSize(Main.Scaling);
            MinWidth = Math.Min(MinWidth, Room.Width);
            MinHeight = Math.Min(MinHeight, Room.Height - FrameHeight);
            Width = Math.Min(Width, Room.Width);
            Height = Math.Min(Height, Room.Height - FrameHeight);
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
            if (Event.Source is Visual Source && Source.FindAncestorOfType<Button>(true)?.DataContext is ProfileViewModel Profile
                && Profile.LaunchCommand.CanExecute(null))
                Profile.LaunchCommand.Execute(null);
        }

        private void CancelCloseClick(object? Sender, RoutedEventArgs Event)
        {
            SetCloseOverlay(false);
        }

        private void ShortcutKeyDown(object? Sender, KeyEventArgs Event)
        {
            if (IsAsking)
                return;

            bool Control = Event.KeyModifiers == KeyModifiers.Control;
            ProfileViewModel? Profile = ViewModel.IsProfilePage ? ViewModel.SelectedProfile
                : (FocusManager?.GetFocusedElement() as Control)?.DataContext as ProfileViewModel
                ?? (ViewModel.IsLibraryPage ? ViewModel.Home.Featured : null);

            if ((Control && Event.Key == Key.Enter || Event.KeyModifiers == KeyModifiers.None && Event.Key == Key.F5)
                && Profile != null && Profile.CanLaunch && Profile.LaunchCommand.CanExecute(null))
                Profile.LaunchCommand.Execute(null);
            else if (Event.KeyModifiers == KeyModifiers.Shift && Event.Key == Key.F5 && Profile != null && Profile.IsRunning)
                Profile.StopCommand.Execute(null);
            else if (Control && Event.Key == Key.N)
                ViewModel.AddProfileCommand.Execute(null);
            else if (Control && Event.Key == Key.F && (ViewModel.HasProfiles || ViewModel.Home.ShownStore != null))
            {
                ViewModel.ShowLibraryCommand.Execute(null);
                Dispatcher.UIThread.Post(() => PageHost.FindDescendantOfType<LibraryPage>()?.FocusSearch(), DispatcherPriority.Loaded);
            }
            else if (Event.KeyModifiers == KeyModifiers.Alt && Event.Key == Key.Left && (ViewModel.IsProfilePage || ViewModel.IsGamePage))
                ViewModel.ShowLibraryCommand.Execute(null);
            else if (Control && Event.Key == Key.Oem3)
                ViewModel.Output.ToggleCommand.Execute(null);
            else
                return;

            Event.Handled = true;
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
            SetCovered(Visible || ViewModel.PackagePromptVisible);
        }

        private void SetCovered(bool Covered)
        {
            Sidebar.IsEnabled = !Covered;
            ContentHost.IsEnabled = !Covered;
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

        private bool IsAsking => CloseOverlay.IsVisible || ViewModel.PackagePromptVisible;

        private void DragOver(object? Sender, DragEventArgs Event)
        {
            ViewModel.FileOffered = !IsAsking && Event.DataTransfer.Contains(DataFormat.File);
            Event.DragEffects = ViewModel.FileOffered ? DragDropEffects.Copy : DragDropEffects.None;
        }

        private void Drop(object? Sender, DragEventArgs Event)
        {
            ViewModel.FileOffered = false;
            IStorageItem[]? Items = Event.DataTransfer.TryGetFiles();
            if (Items == null || IsAsking)
                return;

            if (Event.Source is Visual Source && Source.FindAncestorOfType<TextBox>(true) is TextBox Box)
            {
                string? First = Items.Length != 0 ? Items[0].TryGetLocalPath() : null;
                if (First != null && !Box.IsReadOnly)
                    Box.SetCurrentValue(TextBox.TextProperty, First);

                return;
            }

            ViewModel.AddDroppedFiles(Items.Select(Item => Item.TryGetLocalPath()).OfType<string>().Where(File.Exists));
        }
    }
}
