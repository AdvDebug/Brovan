using Avalonia.Controls;

namespace BrovanGUI.Views
{
    public partial class DownloadsPage : UserControl
    {
        public DownloadsPage()
        {
            InitializeComponent();
            ScrollRoom.Underline(Scroller, Bar);
            ScrollRoom.Glide(Scroller);
        }
    }
}
