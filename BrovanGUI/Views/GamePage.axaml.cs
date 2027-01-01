using Avalonia.Controls;

namespace BrovanGUI.Views
{
    public partial class GamePage : UserControl
    {
        public GamePage()
        {
            InitializeComponent();
            ScrollRoom.Glide(Scroller);
            SizeChanged += (_, _) => Artwork.Height = ProfilePage.ArtworkHeight(Bounds.Width);
            DataContextChanged += (_, _) => Scroller.Offset = default;
        }
    }
}
