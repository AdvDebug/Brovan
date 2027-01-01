using Avalonia;
using Avalonia.Controls;
using Avalonia.Interactivity;
using Avalonia.Controls.Primitives;
using Avalonia.VisualTree;

namespace BrovanGUI.Views
{
    public class Section : HeaderedContentControl
    {
        public static readonly StyledProperty<object?> ActionsProperty = AvaloniaProperty.Register<Section, object?>(nameof(Actions));

        public static readonly RoutedEvent<RoutedEventArgs> ArrivedEvent = RoutedEvent.Register<Section, RoutedEventArgs>("Arrived", RoutingStrategies.Bubble);

        protected override void OnAttachedToVisualTree(VisualTreeAttachmentEventArgs Event)
        {
            base.OnAttachedToVisualTree(Event);
            RaiseEvent(new RoutedEventArgs(ArrivedEvent));
        }

        public object? Actions
        {
            get => GetValue(ActionsProperty);
            set => SetValue(ActionsProperty, value);
        }
    }

    public sealed class SectionNav : StackPanel
    {
        private const double TopSpace = 14;

        private readonly List<Section> Sections = new List<Section>();
        private ScrollViewer? Scroller;
        private Control? Root;
        private double Covered;
        private bool Stale;
        private Section? Chosen;
        private double ChosenAt;

        public void Follow(ScrollViewer Scroller, Control Root, double Covered)
        {
            this.Scroller = Scroller;
            this.Root = Root;
            this.Covered = Covered;
            Scroller.ScrollChanged += (_, _) => Mark();
            Root.AddHandler(Section.ArrivedEvent, (_, _) => Stale = true);
            Scroller.LayoutUpdated += (_, _) =>
            {
                if (Stale || Sections.Exists(Item => !Item.IsAttachedToVisualTree()))
                    Collect();
            };
        }

        private void Collect()
        {
            Stale = false;
            List<Section> Found = Root!.GetVisualDescendants().OfType<Section>().Where(Item => Item.IsVisible).ToList();
            if (Found.SequenceEqual(Sections))
                return;

            Sections.Clear();
            Sections.AddRange(Found);
            Children.Clear();
            foreach (Section Item in Sections)
            {
                Button Link = new Button { Content = Item.Header, Classes = { "sectionlink" } };
                Link.Click += (_, _) =>
                {
                    Scroller!.Offset = new Vector(0, Math.Max(0, TopOf(Item) - Covered - TopSpace));
                    Chosen = Item;
                    ChosenAt = Scroller.Offset.Y;
                    Mark();
                };
                Children.Add(Link);
            }

            Mark();
        }

        private double TopOf(Section Item) => Item.TranslatePoint(default, (Visual)Scroller!.Content!)?.Y ?? 0;

        private void Mark()
        {
            if (Sections.Count == 0)
                return;

            int Current = 0;
            bool AtEnd = Scroller!.Offset.Y > 0 && Scroller.Offset.Y >= Scroller.Extent.Height - Scroller.Viewport.Height - 1;
            if (Chosen != null && Scroller.Offset.Y == ChosenAt && Sections.Contains(Chosen))
                Current = Sections.IndexOf(Chosen);
            else if (AtEnd)
                Current = Sections.Count - 1;
            else
            {
                // At the top of the page the first section counts, however short it is.
                double Line = Scroller.Offset.Y + Covered + 2 * TopSpace + Math.Min(Scroller.Offset.Y, Scroller.Viewport.Height / 4);
                for (int i = 1; i < Sections.Count && TopOf(Sections[i]) <= Line; i++)
                    Current = i;
            }

            for (int i = 0; i < Children.Count; i++)
                Children[i].Classes.Set("active", i == Current);
        }
    }
}
