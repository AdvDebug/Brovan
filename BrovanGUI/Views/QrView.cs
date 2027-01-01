using Avalonia;
using Avalonia.Controls;
using Avalonia.Media;

namespace BrovanGUI.Views
{
    public sealed class QrView : Control
    {
        // The standard asks for four empty modules on every side.
        private const int Quiet = 4;

        public static readonly StyledProperty<string?> ModulesProperty = AvaloniaProperty.Register<QrView, string?>(nameof(Modules));

        static QrView() => AffectsRender<QrView>(ModulesProperty);

        public string? Modules
        {
            get => GetValue(ModulesProperty);
            set => SetValue(ModulesProperty, value);
        }

        public override void Render(DrawingContext Context)
        {
            Context.FillRectangle(Brushes.White, new Rect(Bounds.Size));
            int Size = (int)Math.Sqrt(Modules?.Length ?? 0);
            if (Size == 0)
                return;

            double Scale = TopLevel.GetTopLevel(this)?.RenderScaling ?? 1;
            double Dot = Math.Max(1, Math.Floor(Bounds.Width * Scale / (Size + 2 * Quiet))) / Scale;
            double Start = Math.Floor((Bounds.Width - Dot * Size) / 2 * Scale) / Scale;
            for (int i = 0; i < Size * Size; i++)
            {
                if (Modules![i] == '1')
                    Context.FillRectangle(Brushes.Black, new Rect(Start + i % Size * Dot, Start + i / Size * Dot, Dot, Dot));
            }
        }
    }
}
