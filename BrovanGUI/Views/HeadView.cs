using Avalonia;
using Avalonia.Controls;
using Avalonia.Media;
using Avalonia.Media.Imaging;

namespace BrovanGUI.Views
{
    public sealed class HeadView : Control
    {
        public static readonly StyledProperty<double> DotProperty = AvaloniaProperty.Register<HeadView, double>(nameof(Dot), 1);

        private static readonly Lazy<Bitmap> Head = new Lazy<Bitmap>(() => CompanionView.LoadSheet("head"));

        static HeadView()
        {
            AffectsMeasure<HeadView>(DotProperty);
        }

        public double Dot
        {
            get => GetValue(DotProperty);
            set => SetValue(DotProperty, value);
        }

        protected override Size MeasureOverride(Size Available)
        {
            return Head.Value.PixelSize.ToSize(1) * CompanionView.DeviceScale(this, Dot);
        }

        public override void Render(DrawingContext Context)
        {
            using (Context.PushRenderOptions(new RenderOptions { BitmapInterpolationMode = BitmapInterpolationMode.None }))
                Context.DrawImage(Head.Value, new Rect(Head.Value.Size), new Rect(Bounds.Size));
        }
    }
}
