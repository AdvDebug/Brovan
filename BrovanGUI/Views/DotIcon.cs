using Avalonia;
using Avalonia.Controls;
using Avalonia.Media;

namespace BrovanGUI.Views
{
    public sealed class DotIcon : Control
    {
        // One word for each row, with a 1 for each dot.
        public static readonly StyledProperty<string> RowsProperty = AvaloniaProperty.Register<DotIcon, string>(nameof(Rows), string.Empty);
        public static readonly StyledProperty<double> DotProperty = AvaloniaProperty.Register<DotIcon, double>(nameof(Dot), 1);
        public static readonly StyledProperty<IBrush?> FillProperty = AvaloniaProperty.Register<DotIcon, IBrush?>(nameof(Fill));

        static DotIcon()
        {
            AffectsMeasure<DotIcon>(RowsProperty, DotProperty);
            AffectsRender<DotIcon>(RowsProperty, DotProperty, FillProperty);
        }

        public string Rows
        {
            get => GetValue(RowsProperty);
            set => SetValue(RowsProperty, value);
        }

        public double Dot
        {
            get => GetValue(DotProperty);
            set => SetValue(DotProperty, value);
        }

        public IBrush? Fill
        {
            get => GetValue(FillProperty);
            set => SetValue(FillProperty, value);
        }

        protected override Size MeasureOverride(Size Available)
        {
            string[] Lines = Rows.Split(' ');
            return new Size(Lines.Max(Line => Line.Length), Lines.Length) * CompanionView.DeviceScale(this, Dot);
        }

        public override void Render(DrawingContext Context)
        {
            if (Fill == null)
                return;

            string[] Lines = Rows.Split(' ');
            double Side = CompanionView.DeviceScale(this, Dot);
            for (int y = 0; y < Lines.Length; y++)
            {
                for (int x = 0; x < Lines[y].Length; x++)
                {
                    int From = x;
                    while (x < Lines[y].Length && Lines[y][x] == '1')
                        x++;
                    if (x > From)
                        Context.FillRectangle(Fill, new Rect(From * Side, y * Side, (x - From) * Side, Side));
                }
            }
        }
    }
}
