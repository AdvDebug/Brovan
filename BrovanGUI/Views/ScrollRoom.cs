using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Presenters;
using Avalonia.Input;
using Avalonia.Interactivity;
using BrovanGUI.Models;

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

        private const double NotchLength = 50;
        private const double GlideMilliseconds = 45;

        // The framework jumps by a whole notch. The small steps of a touchpad are smooth already.
        public static void Glide(ScrollViewer Scroller)
        {
            double Target = 0, Expected = 0;
            TimeSpan? Last = null;
            bool Moving = false;

            double Furthest() => Math.Max(0, Scroller.Extent.Height - Scroller.Viewport.Height);

            void Step(TimeSpan Now)
            {
                // A virtual list only guesses its height until its last rows are made.
                Target = Math.Min(Target, Furthest());
                double At = Scroller.Offset.Y;
                double Passed = Last is TimeSpan Before ? (Now - Before).TotalMilliseconds : GlideMilliseconds / 3;
                Last = Now;
                double Left = Target - At;
                if (Math.Abs(At - Expected) > 1 || Math.Abs(Left) < 0.5 || TopLevel.GetTopLevel(Scroller) is not TopLevel Top)
                {
                    Moving = false;
                    return;
                }

                double Next = Math.Abs(Left) < 1.5 ? Target : At + Left * (1 - Math.Exp(-Passed / GlideMilliseconds));
                Scroller.Offset = Scroller.Offset.WithY(Next);
                Expected = Scroller.Offset.Y;
                Top.RequestAnimationFrame(Step);
            }

            void Turn(PointerWheelEventArgs Event)
            {
                double Notches = Event.Delta.Y;
                if (Event.KeyModifiers != KeyModifiers.None || !Moving && Math.Abs(Notches) < 1 || !BrovanHost.AnimationsEnabled || TopLevel.GetTopLevel(Scroller) is not TopLevel Top)
                    return;

                double From = Moving ? Target : Scroller.Offset.Y;
                Target = Math.Clamp(From - Notches * NotchLength, 0, Furthest());
                if (Target == Scroller.Offset.Y)
                    return;

                Event.Handled = true;
                if (Moving)
                    return;

                Moving = true;
                Last = null;
                Expected = Scroller.Offset.Y;
                Top.RequestAnimationFrame(Step);
            }

            // Over a gap the event starts at the presenter, which is above the content and scrolls by itself.
            ((Control)Scroller.Content!).AddHandler(InputElement.PointerWheelChangedEvent, (_, Event) => Turn(Event));
            Scroller.AddHandler(InputElement.PointerWheelChangedEvent, (_, Event) =>
            {
                if (Event.Source is ScrollContentPresenter Gap && Gap.TemplatedParent == Scroller)
                    Turn(Event);
            }, RoutingStrategies.Tunnel);
        }

        public static void Underline(ScrollViewer Scroller, Border Bar)
        {
            Scroller.ScrollChanged += (_, _) => Bar.Classes.Set("scrolled", Scroller.Offset.Y > 0);
        }
    }
}
