using Avalonia;
using Avalonia.Controls;
using Avalonia.Threading;

namespace BrovanGUI.Views
{
    public static class TakeFocus
    {
        public static readonly AttachedProperty<bool> WhenProperty = AvaloniaProperty.RegisterAttached<Control, bool>("When", typeof(TakeFocus));

        static TakeFocus() => WhenProperty.Changed.AddClassHandler<Control>((Which, Event) =>
        {
            // The layout makes it visible after this change.
            if (Event.NewValue is true)
                Dispatcher.UIThread.Post(() => Which.Focus(), DispatcherPriority.Loaded);
        });

        public static bool GetWhen(Control Which) => Which.GetValue(WhenProperty);

        public static void SetWhen(Control Which, bool Value) => Which.SetValue(WhenProperty, Value);
    }
}
