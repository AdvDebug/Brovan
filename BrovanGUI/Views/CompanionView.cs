using Avalonia;
using Avalonia.Automation;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Interactivity;
using Avalonia.Media;
using Avalonia.Media.Imaging;
using Avalonia.Platform;
using Avalonia.Styling;
using Avalonia.Threading;
using Avalonia.VisualTree;
using BrovanGUI.Models;

namespace BrovanGUI.Views
{
    public enum CompanionScene
    {
        Playing,
        Waiting,
        Repairing,
        Greeting,
        Thinking,
    }

    public sealed class CompanionView : Control
    {
        public static readonly StyledProperty<CompanionScene> SceneProperty =
            AvaloniaProperty.Register<CompanionView, CompanionScene>(nameof(Scene));

        public static readonly StyledProperty<int> StepsDoneProperty =
            AvaloniaProperty.Register<CompanionView, int>(nameof(StepsDone));

        public static readonly StyledProperty<bool> OfferedProperty =
            AvaloniaProperty.Register<CompanionView, bool>(nameof(Offered));

        public static readonly DirectProperty<CompanionView, string> LineProperty =
            AvaloniaProperty.RegisterDirect<CompanionView, string>(nameof(Line), View => View.Line);

        private const int CellWidth = 100;
        private const int CellHeight = 60;
        private const int CropBottom = 56;
        private const double Zoom = 3;
        private const int RestAfterMilliseconds = 30000;
        private const int LoopsBetweenExtras = 3;
        private const int WakesAtHour = 6;
        private const int PluggedInAt = 4;

        private static readonly SceneData[] Scenes =
        {
            new SceneData("BB plays a game", 12, 82, 14,
                Act.Run(0, 0, 170, 130, 130, 130, 110, 150, 130, 130, 120, 120, 330, 220, 220, 220, 300)),
            new SceneData("BB waits for a game", 12, 82, 21,
                Act.Run(1, 0, 260, 260, 130, 130, 130, 260, 340, 340, 340, 120, 420, 420, 110))
            {
                Rest = Act.Blink(1, 10, 12),
                Take = Act.Run(7, 0, 170, 130, 120, 140, 90, 70),
                Held = Act.Run(7, 6, 150, 150, 150, 150, 150, 150),
                Lose = Act.Run(7, 12, 120, 900, 110),
                Asleep = Act.Run(8, 0, 1500, 800, 800, 1500, 500),
            },
            new SceneData("BB repairs his television", 12, 82, 11,
                Act.Run(2, 4, 230, 170, 120, 260, 230, 170, 120, 260, 230, 170, 120, 260, 420, 420, 110))
            {
                Intro = Act.Run(2, 0, 420, 150, 260, 240),
                Rest = Act.Blink(2, 17, 18),
            },
            new SceneData("BB waves hello", 34, 34, 20,
                Act.Run(4, 0, 410, 170, 340, 100, 60, 75, 250, 340, 110, 80, 72, 78))
            {
                Overhang = 8,
                Intro = Act.Run(3, 0, 700, 100, 65, 90, 140, 70, 115, 70, 112, 85, 165, 600),
                Rest = Act.Blink(4, 0, 4),
                Cheer = Act.Run(5, 8, 110, 85, 78, 90, 120, 95, 65, 95, 170, 245),
                Extras = new[]
                {
                    Act.Run(5, 0, 90, 72, 75, 80, 700, 120, 700, 160),
                    Act.Run(6, 0, 150, 140, 90, 80, 480, 80, 480, 700),
                    Act.Run(4, 12, 80, 76, 80, 500, 105, 700),
                },
            },
            new SceneData("BB thinks about it", 32, 36, 12,
                Act.Run(6, 8, 480, 80, 480, 1400, 110))
            {
                Intro = Act.Run(6, 0, 150, 140, 90, 80),
                Rest = Act.Blink(6, 11, 12),
            },
        };

        private readonly DispatcherTimer Timer;
        private Bitmap? Sheet;
        private Window? Host;
        private Visual[] Above = Array.Empty<Visual>();
        private Act Current = Scenes[0].Loop;
        private int Frame;
        private int LoopsShown;
        private int NextExtra;
        private long AwakeUntil;
        private string Said = string.Empty;

        static CompanionView()
        {
            AffectsMeasure<CompanionView>(SceneProperty);
            StepsDoneProperty.Changed.AddClassHandler<CompanionView>((View, Change) => View.StepsChanged(Change.GetOldValue<int>(), Change.GetNewValue<int>()));
            // Avalonia reports a drag that moves from one control to the next as a leave and an enter.
            OfferedProperty.Changed.AddClassHandler<CompanionView>((View, _) => Dispatcher.UIThread.Post(View.FollowOffer));
        }

        public CompanionView()
        {
            Timer = new DispatcherTimer(DispatcherPriority.Background);
            Timer.Tick += (_, _) => Advance();
            ActualThemeVariantChanged += (_, _) =>
            {
                Sheet?.Dispose();
                Sheet = null;
                InvalidateVisual();
            };
        }

        public CompanionScene Scene
        {
            get => GetValue(SceneProperty);
            set => SetValue(SceneProperty, value);
        }

        public int StepsDone
        {
            get => GetValue(StepsDoneProperty);
            set => SetValue(StepsDoneProperty, value);
        }

        public bool Offered
        {
            get => GetValue(OfferedProperty);
            set => SetValue(OfferedProperty, value);
        }

        public string Line
        {
            get => Said;
            private set => SetAndRaise(LineProperty, ref Said, value);
        }

        private SceneData Data => Scenes[(int)Scene];

        private Act Settled => Offered && Data.Held != null ? Data.Held
            : Data.Asleep != null && DateTime.Now.Hour < WakesAtHour ? Data.Asleep : Data.Loop;

        internal static double DeviceScale(Visual Target, double Wanted)
        {
            double Scaling = TopLevel.GetTopLevel(Target)?.RenderScaling ?? 1;
            return Math.Max(1, Math.Round(Wanted * Scaling)) / Scaling;
        }

        // His outline is as dark as the dark window.
        private Bitmap SceneSheet() => LoadSheet(ActualThemeVariant == ThemeVariant.Light ? "scenes" : "scenes_dark");

        internal static Bitmap LoadSheet(string Name)
        {
            using Stream Source = AssetLoader.Open(new Uri("avares://BrovanGUI/Assets/" + Name + ".png"));
            return new Bitmap(Source);
        }

        protected override void OnAttachedToVisualTree(VisualTreeAttachmentEventArgs Event)
        {
            base.OnAttachedToVisualTree(Event);
            Show(BrovanHost.AnimationsEnabled && Data.Intro != null ? Data.Intro : Settled);
            AutomationProperties.SetName(this, Data.Name);

            Host = TopLevel.GetTopLevel(this) as Window;
            if (Host != null)
            {
                Host.AddHandler(PointerMovedEvent, HostTouched, RoutingStrategies.Tunnel, true);
                Host.PropertyChanged += HostPropertyChanged;
            }
            Above = this.GetSelfAndVisualAncestors().ToArray();
            foreach (Visual Item in Above)
                Item.PropertyChanged += VisibilityChanged;
            UpdateTimer();
        }

        protected override void OnDetachedFromVisualTree(VisualTreeAttachmentEventArgs Event)
        {
            base.OnDetachedFromVisualTree(Event);
            Timer.Stop();
            if (Host != null)
            {
                Host.RemoveHandler(PointerMovedEvent, HostTouched);
                Host.PropertyChanged -= HostPropertyChanged;
                Host = null;
            }
            foreach (Visual Item in Above)
                Item.PropertyChanged -= VisibilityChanged;
            Above = Array.Empty<Visual>();
            Sheet?.Dispose();
            Sheet = null;
        }

        private void VisibilityChanged(object? Sender, AvaloniaPropertyChangedEventArgs Event)
        {
            if (Event.Property == IsVisibleProperty)
                Dispatcher.UIThread.Post(UpdateTimer);
        }

        private bool CanMove => BrovanHost.AnimationsEnabled && IsEffectivelyVisible && Host is { WindowState: not WindowState.Minimized };

        private void HostTouched(object? Sender, PointerEventArgs Event)
        {
            AwakeUntil = Environment.TickCount64 + RestAfterMilliseconds;
            if (Current == Data.Rest)
                Show(Data.Loop);
            else if (!Timer.IsEnabled)
                UpdateTimer();
        }

        private void HostPropertyChanged(object? Sender, AvaloniaPropertyChangedEventArgs Event)
        {
            if (Event.Property == Window.WindowStateProperty || Event.Property == WindowBase.IsActiveProperty)
                UpdateTimer();
        }

        private bool Quiet => Scene != CompanionScene.Playing && (Host is { IsActive: false } || Environment.TickCount64 > AwakeUntil);

        private void UpdateTimer()
        {
            if (!Timer.IsEnabled && (Current == Data.Asleep) != (Settled == Data.Asleep))
                Show(Settled);

            if (!CanMove)
            {
                Timer.Stop();
                return;
            }

            AwakeUntil = Environment.TickCount64 + RestAfterMilliseconds;
            if (Current == Data.Rest && !Quiet)
                Show(Data.Loop);
            else if (!Timer.IsEnabled)
                Schedule();
        }

        private void StepsChanged(int Before, int Now)
        {
            if (Now > Before && Data.Cheer != null && CanMove && Current != Data.Intro)
                Show(Data.Cheer);
        }

        private void FollowOffer()
        {
            bool HasFile = Current == Data.Take || Current == Data.Held;
            if (Data.Held == null || Offered == HasFile)
                return;

            if (!CanMove || !IsEffectivelyEnabled)
                Show(Settled);
            else if (Offered)
                Show(Data.Take!);
            else
                Show(Data.Lose!, Current == Data.Take && Frame < PluggedInAt ? 1 : 0);
        }

        private void Show(Act Next, int From = 0)
        {
            Current = Next;
            Frame = From;
            Line = Next == Data.Asleep ? "Zzz..." : Next == Data.Take || Next == Data.Held ? "For me?" : "Got a game for me?";
            if (CanMove)
                Schedule();
            InvalidateVisual();
        }

        private void Schedule()
        {
            Timer.Interval = TimeSpan.FromMilliseconds(Current.Times[Frame]);
            Timer.Start();
        }

        private void Advance()
        {
            if (++Frame < Current.Cells.Length)
            {
                Schedule();
                InvalidateVisual();
                return;
            }

            Show(NextAct());
        }

        private Act NextAct()
        {
            if (Settled != Data.Loop)
                return Settled;

            if (Quiet)
                return Data.Rest ?? Data.Loop;

            if (Current != Data.Loop || Data.Extras.Length == 0 || ++LoopsShown < LoopsBetweenExtras)
                return Data.Loop;

            LoopsShown = 0;
            return Data.Extras[NextExtra++ % Data.Extras.Length];
        }

        protected override Size MeasureOverride(Size Available)
        {
            double Scale = DeviceScale(this, Zoom);
            return new Size(Data.Width * Scale, (CropBottom - Data.Top) * Scale);
        }

        public override void Render(DrawingContext Context)
        {
            // Avalonia draws a control on a hidden panel too, before it has a size.
            if (Bounds.Width == 0)
                return;

            Sheet ??= SceneSheet();
            double Scale = DeviceScale(this, Zoom);
            int Left = Data.Left - Data.Overhang;
            int Top = Data.Top - Data.Overhang;
            int Width = Data.Width + 2 * Data.Overhang;
            int Height = CropBottom - Top;
            using (Context.PushRenderOptions(new RenderOptions { BitmapInterpolationMode = BitmapInterpolationMode.None }))
            {
                Context.DrawImage(Sheet, new Rect(Current.Cells[Frame] * CellWidth + Left, Current.Row * CellHeight + Top, Width, Height),
                    new Rect(-Data.Overhang * Scale, -Data.Overhang * Scale, Width * Scale, Height * Scale));
            }
        }

        private sealed class Act
        {
            public readonly int Row;
            public readonly int[] Cells;
            public readonly int[] Times;

            private Act(int Row, int[] Cells, int[] Times)
            {
                this.Row = Row;
                this.Cells = Cells;
                this.Times = Times;
            }

            public static Act Run(int Row, int First, params int[] Times)
            {
                int[] Cells = new int[Times.Length];
                for (int i = 0; i < Cells.Length; i++)
                    Cells[i] = First + i;

                return new Act(Row, Cells, Times);
            }

            public static Act Blink(int Row, int Open, int Shut) => new Act(Row, new[] { Open, Shut }, new[] { 3800, 120 });
        }

        private sealed class SceneData
        {
            public readonly string Name;
            public readonly int Left;
            public readonly int Width;
            public readonly int Top;
            public readonly Act Loop;

            public int Overhang { get; init; }
            public Act? Intro { get; init; }
            public Act? Rest { get; init; }
            public Act? Cheer { get; init; }
            public Act? Take { get; init; }
            public Act? Held { get; init; }
            public Act? Lose { get; init; }
            public Act? Asleep { get; init; }
            public Act[] Extras { get; init; } = Array.Empty<Act>();

            public SceneData(string Name, int Left, int Width, int Top, Act Loop)
            {
                this.Name = Name;
                this.Left = Left;
                this.Width = Width;
                this.Top = Top;
                this.Loop = Loop;
            }
        }
    }
}
