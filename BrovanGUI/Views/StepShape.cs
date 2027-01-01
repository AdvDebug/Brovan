using Avalonia;
using Avalonia.Controls;
using Avalonia.Media;

namespace BrovanGUI.Views
{
    public static class StepShape
    {
        public static Geometry Of(Rect Area, double Step, int Steps)
        {
            double Cut = Step * Steps;
            StreamGeometry Shape = new StreamGeometry();
            using StreamGeometryContext Context = Shape.Open();
            Context.BeginFigure(new Point(Area.Left + Cut, Area.Top), true);
            Stairs(Context, new Point(Area.Right - Cut, Area.Top), new Vector(0, Step), new Vector(Step, 0), Steps);
            Stairs(Context, new Point(Area.Right, Area.Bottom - Cut), new Vector(-Step, 0), new Vector(0, Step), Steps);
            Stairs(Context, new Point(Area.Left + Cut, Area.Bottom), new Vector(0, -Step), new Vector(-Step, 0), Steps);
            Stairs(Context, new Point(Area.Left, Area.Top + Cut), new Vector(Step, 0), new Vector(0, -Step), Steps);
            Context.EndFigure(true);
            return Shape;
        }

        public static void DrawLine(DrawingContext Context, IBrush Line, Rect Area, double Step, int Steps, double Pixel)
        {
            Context.DrawGeometry(null, new Pen(Line, Pixel), Of(Area.Deflate(Pixel / 2), Step, Steps));
        }

        private static void Stairs(StreamGeometryContext Context, Point At, Vector First, Vector Second, int Steps)
        {
            Context.LineTo(At);
            for (int i = 0; i < Steps; i++)
            {
                At += First;
                Context.LineTo(At);
                At += Second;
                Context.LineTo(At);
            }
        }
    }

    public sealed class StepBorder : Decorator
    {
        public static readonly StyledProperty<IBrush?> FillProperty = AvaloniaProperty.Register<StepBorder, IBrush?>(nameof(Fill));
        public static readonly StyledProperty<IBrush?> LowerEdgeProperty = AvaloniaProperty.Register<StepBorder, IBrush?>(nameof(LowerEdge));
        public static readonly StyledProperty<IBrush?> RingProperty = AvaloniaProperty.Register<StepBorder, IBrush?>(nameof(Ring));
        public static readonly StyledProperty<IBrush?> LineProperty = AvaloniaProperty.Register<StepBorder, IBrush?>(nameof(Line));
        public static readonly StyledProperty<int> StepsProperty = AvaloniaProperty.Register<StepBorder, int>(nameof(Steps), 1);
        public static readonly StyledProperty<bool> CutsProperty = AvaloniaProperty.Register<StepBorder, bool>(nameof(Cuts));

        private const double StepSize = 3;

        static StepBorder()
        {
            AffectsRender<StepBorder>(FillProperty, LowerEdgeProperty, RingProperty, LineProperty, StepsProperty);
            AffectsArrange<StepBorder>(CutsProperty);
        }

        public IBrush? Fill
        {
            get => GetValue(FillProperty);
            set => SetValue(FillProperty, value);
        }

        public IBrush? LowerEdge
        {
            get => GetValue(LowerEdgeProperty);
            set => SetValue(LowerEdgeProperty, value);
        }

        public IBrush? Ring
        {
            get => GetValue(RingProperty);
            set => SetValue(RingProperty, value);
        }

        public IBrush? Line
        {
            get => GetValue(LineProperty);
            set => SetValue(LineProperty, value);
        }

        public int Steps
        {
            get => GetValue(StepsProperty);
            set => SetValue(StepsProperty, value);
        }

        public bool Cuts
        {
            get => GetValue(CutsProperty);
            set => SetValue(CutsProperty, value);
        }

        protected override Size ArrangeOverride(Size Final)
        {
            Size Used = base.ArrangeOverride(Final);
            Clip = Cuts ? StepShape.Of(new Rect(Used), CompanionView.DeviceScale(this, StepSize), Steps) : null;
            return Used;
        }

        public override void Render(DrawingContext Context)
        {
            double Step = CompanionView.DeviceScale(this, StepSize);
            Rect Area = new Rect(Bounds.Size);
            if (Area.Width < 2 * Step * Steps || Area.Height < 2 * Step * Steps)
                return;

            if (LowerEdge != null)
                Context.DrawGeometry(LowerEdge, null, StepShape.Of(Area, Step, Steps));
            if (Fill != null)
                Context.DrawGeometry(Fill, null, StepShape.Of(LowerEdge == null ? Area : Area.WithHeight(Area.Height - Step), Step, Steps));
            if (Line != null)
                StepShape.DrawLine(Context, Line, Area, Step, Steps, CompanionView.DeviceScale(this, 0));
            if (Ring != null)
                Context.DrawGeometry(null, new Pen(Ring, 2), StepShape.Of(Area.Inflate(3), Step, Steps + 1));
        }
    }

    public sealed class DotFrame : Control
    {
        public static readonly StyledProperty<IBrush?> FillProperty = AvaloniaProperty.Register<DotFrame, IBrush?>(nameof(Fill));
        public static readonly StyledProperty<IBrush?> BackgroundProperty = AvaloniaProperty.Register<DotFrame, IBrush?>(nameof(Background));

        private const double DotSize = 3;
        private const int Every = 3;

        static DotFrame()
        {
            AffectsRender<DotFrame>(FillProperty, BackgroundProperty);
        }

        public IBrush? Background
        {
            get => GetValue(BackgroundProperty);
            set => SetValue(BackgroundProperty, value);
        }

        public IBrush? Fill
        {
            get => GetValue(FillProperty);
            set => SetValue(FillProperty, value);
        }

        public override void Render(DrawingContext Context)
        {
            if (Fill == null)
                return;

            double Dot = CompanionView.DeviceScale(this, DotSize);
            int Columns = (int)(Bounds.Width / Dot), Rows = (int)(Bounds.Height / Dot);
            // Every corner gets a dot.
            Columns -= (Columns - 1) % Every;
            Rows -= (Rows - 1) % Every;
            double Pixel = CompanionView.DeviceScale(this, 0);
            double Left = Math.Floor((Bounds.Width - Columns * Dot) / 2 / Pixel) * Pixel;
            double Top = Math.Floor((Bounds.Height - Rows * Dot) / 2 / Pixel) * Pixel;
            using var Moved = Context.PushTransform(Matrix.CreateTranslation(Left, Top));
            if (Background != null)
                Context.FillRectangle(Background, new Rect(0, 0, Columns * Dot, Rows * Dot));

            for (int x = 0; x < Columns; x += Every)
            {
                Context.FillRectangle(Fill, new Rect(x * Dot, 0, Dot, Dot));
                Context.FillRectangle(Fill, new Rect(x * Dot, (Rows - 1) * Dot, Dot, Dot));
            }

            for (int y = Every; y < Rows - 1; y += Every)
            {
                Context.FillRectangle(Fill, new Rect(0, y * Dot, Dot, Dot));
                Context.FillRectangle(Fill, new Rect((Columns - 1) * Dot, y * Dot, Dot, Dot));
            }
        }
    }

    public sealed class Dissolve : Control
    {
        public static readonly StyledProperty<IBrush?> FillProperty = AvaloniaProperty.Register<Dissolve, IBrush?>(nameof(Fill));
        public static readonly StyledProperty<Dock> SideProperty = AvaloniaProperty.Register<Dissolve, Dock>(nameof(Side), Dock.Bottom);

        private const double DotSize = 3;

        // Bayer's order. Neighbouring dots differ as much as they can.
        private static readonly int[,] Order = { { 0, 8, 2, 10 }, { 12, 4, 14, 6 }, { 3, 11, 1, 9 }, { 15, 7, 13, 5 } };

        private Geometry? Dots;
        private (Size Area, double Dot, Dock Side) DrawnFor;

        static Dissolve()
        {
            AffectsRender<Dissolve>(FillProperty, SideProperty);
            IsHitTestVisibleProperty.OverrideDefaultValue<Dissolve>(false);
        }

        public IBrush? Fill
        {
            get => GetValue(FillProperty);
            set => SetValue(FillProperty, value);
        }

        public Dock Side
        {
            get => GetValue(SideProperty);
            set => SetValue(SideProperty, value);
        }

        public override void Render(DrawingContext Context)
        {
            if (Fill == null || Bounds.Width < 1 || Bounds.Height < 1)
                return;

            (Size Area, double Dot, Dock Side) Wanted = (Bounds.Size, CompanionView.DeviceScale(this, DotSize), Side);
            if (Dots == null || DrawnFor != Wanted)
            {
                DrawnFor = Wanted;
                Dots = Build(Wanted.Area, Wanted.Dot);
            }

            Context.DrawGeometry(Fill, null, Dots);
        }

        private Geometry Build(Size Area, double Dot)
        {
            bool Across = Side == Dock.Left;
            int Columns = (int)Math.Ceiling(Area.Width / Dot), Rows = Across ? (int)Math.Ceiling(Area.Height / Dot) : (int)(Area.Height / Dot);
            double Top = Across ? 0 : Area.Height - Rows * Dot;
            int Length = Across ? Columns : Rows;
            StreamGeometry Shape = new StreamGeometry();
            using StreamGeometryContext Context = Shape.Open();
            for (int y = 0; y < Rows; y++)
            {
                int From = -1;
                for (int x = 0; x <= Columns; x++)
                {
                    int Along = Across ? Columns - 1 - x : y;
                    bool Filled = x < Columns && (Order[y & 3, x & 3] + 0.5) / 16 < (Along + 1.0) / (Length + 1);
                    if (Filled && From < 0)
                        From = x;
                    if (Filled || From < 0)
                        continue;

                    Context.BeginFigure(new Point(From * Dot, Top + y * Dot), true);
                    Context.LineTo(new Point(x * Dot, Top + y * Dot));
                    Context.LineTo(new Point(x * Dot, Top + (y + 1) * Dot));
                    Context.LineTo(new Point(From * Dot, Top + (y + 1) * Dot));
                    Context.EndFigure(true);
                    From = -1;
                }
            }

            return Shape;
        }
    }
}
