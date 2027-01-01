using Avalonia.Controls;

namespace BrovanGUI.Views
{
    public partial class SetupPage : UserControl
    {
        public SetupPage()
        {
            InitializeComponent();
            ScrollRoom.Keep((Control)Scroller.Content!, 0);
            ScrollRoom.Underline(Scroller, Bar);
        }
    }
}
