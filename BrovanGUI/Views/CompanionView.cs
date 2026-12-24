using Avalonia;
using Avalonia.Automation;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Interactivity;
using Avalonia.Media;
using Avalonia.Media.Imaging;
using Avalonia.Platform;
using Avalonia.Threading;
using BrovanGUI.Models;

namespace BrovanGUI.Views
{
    public enum CompanionScene
    {
        Playing,
        Waiting,
        Repairing,
        Greeting,
    }

    public sealed class CompanionView : Control
    {
        public static readonly StyledProperty<CompanionScene> SceneProperty =
            AvaloniaProperty.Register<CompanionView, CompanionScene>(nameof(Scene));

        private const int CellWidth = 100;
        private const int CellHeight = 60;
        private const int CropBottom = 56;
        private const double Zoom = 3;
        private const int RestAfterMilliseconds = 30000;

        private static readonly SceneData[] Scenes =
        {
            new SceneData("BB plays a game", 12, 82, 14, 0, 170, 130, 130, 130, 110, 150, 130, 130, 120, 120, 330, 220, 220, 220, 300),
            new SceneData("BB waits for a game", 12, 82, 22, 0, 260, 260, 130, 130, 130, 260, 340, 340, 340, 120, 420, 420, 110),
            new SceneData("BB repairs his television", 12, 82, 11, 4, 420, 150, 260, 240,
                230, 170, 120, 260, 230, 170, 120, 260, 230, 170, 120, 260, 420, 420, 110),
            new SceneData("BB waves hello", 34, 34, 20, 11, 700, 100, 65, 90, 140, 70, 115, 70, 112, 85, 165, 1000),
        };

        private readonly DispatcherTimer Timer;
        private Bitmap? Sheet;
        private Window? Host;
        private int Frame;
        private long AwakeUntil;

        static CompanionView()
        {
            AffectsMeasure<CompanionView>(SceneProperty);
        }

        public CompanionView()
        {
            Timer = new DispatcherTimer(DispatcherPriority.Background);
            Timer.Tick += (_, _) => Advance();
        }

        public CompanionScene Scene
        {
            get => GetValue(SceneProperty);
            set => SetValue(SceneProperty, value);
        }

        private SceneData Data => Scenes[(int)Scene];

        internal static double DeviceScale(Visual Target, double Wanted)
        {
            double Scaling = TopLevel.GetTopLevel(Target)?.RenderScaling ?? 1;
            return Math.Max(1, Math.Round(Wanted * Scaling)) / Scaling;
        }

        internal static Bitmap LoadSheet(string Name)
        {
            using Stream Source = AssetLoader.Open(new Uri("avares://BrovanGUI/Assets/" + Name + ".png"));
            return new Bitmap(Source);
        }

        protected override void OnAttachedToVisualTree(VisualTreeAttachmentEventArgs Event)
        {
            base.OnAttachedToVisualTree(Event);
            Sheet = LoadSheet("scenes");
            Frame = BrovanHost.AnimationsEnabled ? 0 : Data.LoopStart;
            AutomationProperties.SetName(this, Data.Name);

            Host = TopLevel.GetTopLevel(this) as Window;
            if (Host != null)
            {
                Host.AddHandler(PointerMovedEvent, HostTouched, RoutingStrategies.Tunnel, true);
                Host.PropertyChanged += HostPropertyChanged;
            }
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
            Sheet?.Dispose();
            Sheet = null;
        }

        private void HostTouched(object? Sender, PointerEventArgs Event)
        {
            AwakeUntil = Environment.TickCount64 + RestAfterMilliseconds;
            if (!Timer.IsEnabled && IsEffectivelyVisible)
                UpdateTimer();
        }

        private void HostPropertyChanged(object? Sender, AvaloniaPropertyChangedEventArgs Event)
        {
            if (Event.Property == Window.WindowStateProperty || Event.Property == WindowBase.IsActiveProperty)
                UpdateTimer();
        }

        private void UpdateTimer()
        {
            bool Seen = Host == null || Host.WindowState != WindowState.Minimized && (Host.IsActive || Scene == CompanionScene.Playing);
            bool Still = Data.LoopStart == Data.Times.Length - 1 && Frame == Data.LoopStart;
            if (!Seen || Still || !BrovanHost.AnimationsEnabled)
            {
                Timer.Stop();
                return;
            }

            if (!Timer.IsEnabled)
            {
                AwakeUntil = Environment.TickCount64 + RestAfterMilliseconds;
                Timer.Interval = TimeSpan.FromMilliseconds(Data.Times[Frame]);
                Timer.Start();
            }
        }

        private void Advance()
        {
            if (!IsEffectivelyVisible)
            {
                Timer.Stop();
                return;
            }

            Frame = Frame + 1 < Data.Times.Length ? Frame + 1 : Data.LoopStart;
            Timer.Interval = TimeSpan.FromMilliseconds(Data.Times[Frame]);
            InvalidateVisual();
            if (Frame == Data.LoopStart && Scene != CompanionScene.Playing && (Environment.TickCount64 > AwakeUntil || Data.LoopStart == Data.Times.Length - 1))
                Timer.Stop();
        }

        protected override Size MeasureOverride(Size Available)
        {
            double Scale = DeviceScale(this, Zoom);
            return new Size(Data.Width * Scale, (CropBottom - Data.Top) * Scale);
        }

        public override void Render(DrawingContext Context)
        {
            if (Sheet == null)
                return;

            double Scale = DeviceScale(this, Zoom);
            int Height = CropBottom - Data.Top;
            using (Context.PushRenderOptions(new RenderOptions { BitmapInterpolationMode = BitmapInterpolationMode.None }))
            {
                Context.DrawImage(Sheet, new Rect(Frame * CellWidth + Data.Left, (int)Scene * CellHeight + Data.Top, Data.Width, Height),
                    new Rect(0, 0, Data.Width * Scale, Height * Scale));
            }
        }

        private sealed class SceneData
        {
            public readonly string Name;
            public readonly int Left;
            public readonly int Width;
            public readonly int Top;
            public readonly int LoopStart;
            public readonly int[] Times;

            public SceneData(string Name, int Left, int Width, int Top, int LoopStart, params int[] Times)
            {
                this.Name = Name;
                this.Left = Left;
                this.Width = Width;
                this.Top = Top;
                this.LoopStart = LoopStart;
                this.Times = Times;
            }
        }
    }
}
