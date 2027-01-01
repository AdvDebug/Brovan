using System.Globalization;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Documents;
using Avalonia.Media;
using Avalonia.Media.Imaging;
using Avalonia.Styling;
using BrovanGUI.Models;

namespace BrovanGUI.Views
{
    public sealed class CoverView : Control
    {
        public static readonly StyledProperty<LazyArt?> CoverProperty = AvaloniaProperty.Register<CoverView, LazyArt?>(nameof(Cover));
        public static readonly StyledProperty<Bitmap?> IconProperty = AvaloniaProperty.Register<CoverView, Bitmap?>(nameof(Icon));
        public static readonly StyledProperty<Color> TintProperty = AvaloniaProperty.Register<CoverView, Color>(nameof(Tint));
        public static readonly StyledProperty<string?> InitialProperty = AvaloniaProperty.Register<CoverView, string?>(nameof(Initial));
        public static readonly StyledProperty<IBrush?> RingProperty = AvaloniaProperty.Register<CoverView, IBrush?>(nameof(Ring));
        public static readonly StyledProperty<IBrush?> InkProperty = AvaloniaProperty.Register<CoverView, IBrush?>(nameof(Ink));
        public static readonly StyledProperty<IBrush?> LineProperty = AvaloniaProperty.Register<CoverView, IBrush?>(nameof(Line));
        public static readonly StyledProperty<double> RatioProperty = AvaloniaProperty.Register<CoverView, double>(nameof(Ratio), 1.5);
        public static readonly StyledProperty<int> StepsProperty = AvaloniaProperty.Register<CoverView, int>(nameof(Steps), 2);

        private const double MaxIconSide = 96;
        private const double SmallTile = 72;
        private const double MostColour = 0.28;
        private const int PixelArtSide = 32;
        private const double StepSize = 3;
        private const double RingWidth = 3;
        private const double RingGap = 3;

        static CoverView()
        {
            AffectsRender<CoverView>(CoverProperty, IconProperty, TintProperty, InitialProperty, RingProperty, InkProperty, LineProperty, StepsProperty);
            AffectsMeasure<CoverView>(RatioProperty);
        }

        public LazyArt? Cover
        {
            get => GetValue(CoverProperty);
            set => SetValue(CoverProperty, value);
        }

        public Bitmap? Icon
        {
            get => GetValue(IconProperty);
            set => SetValue(IconProperty, value);
        }

        public Color Tint
        {
            get => GetValue(TintProperty);
            set => SetValue(TintProperty, value);
        }

        public string? Initial
        {
            get => GetValue(InitialProperty);
            set => SetValue(InitialProperty, value);
        }

        public IBrush? Ring
        {
            get => GetValue(RingProperty);
            set => SetValue(RingProperty, value);
        }

        public IBrush? Ink
        {
            get => GetValue(InkProperty);
            set => SetValue(InkProperty, value);
        }

        public IBrush? Line
        {
            get => GetValue(LineProperty);
            set => SetValue(LineProperty, value);
        }

        public double Ratio
        {
            get => GetValue(RatioProperty);
            set => SetValue(RatioProperty, value);
        }

        public int Steps
        {
            get => GetValue(StepsProperty);
            set => SetValue(StepsProperty, value);
        }

        private LazyArt? Shown;

        protected override void OnAttachedToVisualTree(VisualTreeAttachmentEventArgs Event)
        {
            base.OnAttachedToVisualTree(Event);
            Show(Cover);
        }

        protected override void OnDetachedFromVisualTree(VisualTreeAttachmentEventArgs Event)
        {
            base.OnDetachedFromVisualTree(Event);
            Show(null);
        }

        protected override void OnPropertyChanged(AvaloniaPropertyChangedEventArgs Change)
        {
            base.OnPropertyChanged(Change);
            if (Change.Property == CoverProperty && VisualRoot != null)
                Show(Cover);
        }

        private void Show(LazyArt? Next)
        {
            if (Shown == Next)
                return;

            if (Shown != null)
            {
                Shown.Changed -= InvalidateVisual;
                Shown.Leave();
            }

            Shown = Next;
            if (Next == null)
                return;

            Next.Changed += InvalidateVisual;
            Next.Enter();
        }

        protected override Size MeasureOverride(Size Available)
        {
            return double.IsInfinity(Available.Width) ? default : new Size(Available.Width, Available.Width * Ratio);
        }

        public override void Render(DrawingContext Context)
        {
            Rect Area = new Rect(Bounds.Size);
            if (Area.Width < 1 || Area.Height < 1)
                return;

            double Step = CompanionView.DeviceScale(this, StepSize);
            using (Context.PushGeometryClip(StepShape.Of(Area, Step, Steps)))
            {
                if (Cover?.Value is Bitmap Picture)
                    DrawCover(Context, Picture, Area);
                else
                    DrawTile(Context, Area);
            }

            if (Line != null)
                StepShape.DrawLine(Context, Line, Area, Step, Steps, CompanionView.DeviceScale(this, 0));
            if (Ring != null)
                Context.DrawGeometry(null, new Pen(Ring, RingWidth), StepShape.Of(Area.Inflate(RingGap + RingWidth / 2), Step, Steps));
        }

        private static void DrawCover(DrawingContext Context, Bitmap Picture, Rect Area)
        {
            double Scale = Math.Max(Area.Width / Picture.Size.Width, Area.Height / Picture.Size.Height);
            Size Shown = new Size(Area.Width / Scale, Area.Height / Scale);
            Rect From = new Rect(new Point((Picture.Size.Width - Shown.Width) / 2, (Picture.Size.Height - Shown.Height) / 2), Shown);
            using (Context.PushRenderOptions(new RenderOptions { BitmapInterpolationMode = BitmapInterpolationMode.HighQuality }))
                Context.DrawImage(Picture, From, Area);
        }

        private void DrawTile(DrawingContext Context, Rect Area)
        {
            Context.FillRectangle(new SolidColorBrush(TileColour()), Area);

            if (Icon is Bitmap Picture)
                DrawIcon(Context, Picture, Area);
            else if (Initial is string Text && Ink != null)
            {
                FormattedText Letter = new FormattedText(Text, CultureInfo.CurrentCulture, FlowDirection.LeftToRight,
                    new Typeface(TextElement.GetFontFamily(this), FontStyle.Normal, FontWeight.SemiBold), Math.Min(46, Area.Width * 0.4), Ink);
                Context.DrawText(Letter, new Point((Area.Width - Letter.Width) / 2, (Area.Height - Letter.Height) / 2));
            }
        }

        // Only the hue is the icon's own, so that no tile is louder than another.
        private Color TileColour()
        {
            HslColor Own = Tint.ToHsl();
            bool DarkIcon = Own.L > 0.6;
            double Light = ActualThemeVariant == ThemeVariant.Light ? 0.86 : DarkIcon ? 0.38 : 0.2;
            return new HslColor(1, Own.H, Math.Min(Own.S, MostColour), Light).ToRgb();
        }

        // A small old icon grows by whole steps, so its dots stay square.
        private void DrawIcon(DrawingContext Context, Bitmap Picture, Rect Area)
        {
            double Scaling = TopLevel.GetTopLevel(this)?.RenderScaling ?? 1;
            double Wanted = Math.Min(MaxIconSide, Area.Width * (Area.Width < SmallTile ? 0.76 : 0.62)) * Scaling;
            int Dots = Picture.PixelSize.Width;
            bool Whole = Dots <= PixelArtSide && Wanted >= Dots;
            double Side = (Whole ? Math.Floor(Wanted / Dots) * Dots : Wanted) / Scaling;
            double Left = Math.Round((Area.Width - Side) / 2 * Scaling) / Scaling;
            double Top = Math.Round((Area.Height - Side) / 2 * Scaling) / Scaling;
            BitmapInterpolationMode Mode = Whole ? BitmapInterpolationMode.None : BitmapInterpolationMode.HighQuality;
            using (Context.PushRenderOptions(new RenderOptions { BitmapInterpolationMode = Mode }))
                Context.DrawImage(Picture, new Rect(Picture.Size), new Rect(Left, Top, Side, Side));
        }
    }
}
