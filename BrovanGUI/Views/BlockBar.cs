using Avalonia;
using Avalonia.Automation.Peers;
using Avalonia.Automation.Provider;
using Avalonia.Controls;
using Avalonia.Media;

namespace BrovanGUI.Views
{
    public sealed class BlockBar : Control
    {
        private const double Block = 11;
        private const double Gap = 3;

        public static readonly StyledProperty<double> ValueProperty = AvaloniaProperty.Register<BlockBar, double>(nameof(Value));
        public static readonly StyledProperty<IBrush?> FillProperty = AvaloniaProperty.Register<BlockBar, IBrush?>(nameof(Fill));
        public static readonly StyledProperty<IBrush?> RestProperty = AvaloniaProperty.Register<BlockBar, IBrush?>(nameof(Rest));

        static BlockBar()
        {
            AffectsRender<BlockBar>(ValueProperty, FillProperty, RestProperty);
            HeightProperty.OverrideDefaultValue<BlockBar>(Block);
        }

        public double Value
        {
            get => GetValue(ValueProperty);
            set => SetValue(ValueProperty, value);
        }

        public IBrush? Fill
        {
            get => GetValue(FillProperty);
            set => SetValue(FillProperty, value);
        }

        public IBrush? Rest
        {
            get => GetValue(RestProperty);
            set => SetValue(RestProperty, value);
        }

        public override void Render(DrawingContext Context)
        {
            int Count = (int)((Bounds.Width + Gap) / (Block + Gap));
            int Full = Value >= 1 ? Count : (int)(Math.Max(0, Value) * Count);
            for (int i = 0; i < Count; i++)
            {
                if ((i < Full ? Fill : Rest) is IBrush Brush)
                    Context.FillRectangle(Brush, new Rect(i * (Block + Gap), 0, Block, Block));
            }
        }

        protected override AutomationPeer OnCreateAutomationPeer() => new Peer(this);

        private sealed class Peer : ControlAutomationPeer, IRangeValueProvider
        {
            public Peer(BlockBar Owner) : base(Owner)
            {
            }

            public bool IsReadOnly => true;
            public double Minimum => 0;
            public double Maximum => 100;
            public double Value => Math.Round(((BlockBar)Owner).Value * 100);
            public double LargeChange => 0;
            public double SmallChange => 0;

            public void SetValue(double Value)
            {
            }

            protected override AutomationControlType GetAutomationControlTypeCore() => AutomationControlType.ProgressBar;
        }
    }
}
