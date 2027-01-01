using Avalonia;
using Avalonia.Controls;

namespace BrovanGUI.Views
{
    public static class ScrollRoom
    {
        public const double Below = 14;

        public static void Keep(Control Content, double Above)
        {
            Content.AddHandler(Control.RequestBringIntoViewEvent, (_, Event) =>
                Event.TargetRect = Event.TargetRect.Inflate(new Thickness(0, Above, 0, Below)));
        }

        public static void Underline(ScrollViewer Scroller, Border Bar)
        {
            Scroller.ScrollChanged += (_, _) => Bar.Classes.Set("scrolled", Scroller.Offset.Y > 0);
        }
    }
}
