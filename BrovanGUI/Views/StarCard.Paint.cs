using Avalonia;
using Avalonia.Media;
using Avalonia.Media.Imaging;
using Avalonia.Media.Immutable;
using BrovanGUI.Models;

namespace BrovanGUI.Views
{
    public partial class StarCard
    {
        private const int WaveRow = 0;
        private const int LandRow = 1;
        private const int CatchRow = 3;
        private const int IdleRow = 4;
        private const int SmileRow = 5;
        private const int HugRow = 6;
        private const int ByeRow = 7;
        private const int LookUpRow = 8;
        private const int HopRow = 12;
        private const int OfferRow = 13;
        private const int HideRow = 14;
        private const int PeekRow = 15;
        private const int EmptyHandRow = 16;
        private const int SearchRow = 17;
        private const int LostRow = 18;
        private const int AskRow = 19;

        private static readonly string[] StarShape =
        {
            ".......D.......",
            "......DHD......",
            "......DWL......",
            ".....DHWYL.....",
            ".DDDDHWWYYDDDD.",
            "DHWWWHYYYYYYHHD",
            ".LWHYYYYYYYGGL.",
            "..LGYYYYYYGGL..",
            "...LGYYYYYGL...",
            "...DYYYYYYGL...",
            "...DYYGGYYGL...",
            "..DHYGLLGYGGL..",
            "..LYGL...LGGL..",
            "..LGL.....LGL..",
            "..LL.......LL..",
        };

        private static readonly string[] HeartShape =
        {
            ".rr..rr.",
            "rhhrrrrr",
            "rhrrrrrr",
            "rrrrrrrd",
            ".rrrrrd.",
            "..rrrd..",
            "...rd...",
        };

        private static readonly int[] EmptyHandTimes = { 0, 58, 106, 165, 228, 295, 353, 475, 519, 586, 660, 732, 818, 896, 969, 1010 };
        private static readonly int[] SearchTimes = { 0, 46, 87, 127, 171, 213, 280, 353, 435, 531, 593, 656, 704, 745, 796, 827 };
        private static readonly int[] HideTimes = { 0, 90, 174, 228, 270, 310, 350, 390, 502, 650, 945, 1020, 1110, 1205 };
        private static readonly (int At, int Column)[] PeekTimes = { (1340, 1), (1395, 2), (1485, 3), (1610, 2), (1650, 1), (1690, 0) };
        private static readonly int[] LeapColumns = { 6, 7, 8, 8, 8, 9, 10, 11 };
        private static readonly int[] HugGlow = { 14, 14, 13, 11, 8, 5, 3, 2 };

        private static readonly Dictionary<uint, ImmutableSolidColorBrush> Brushes = new Dictionary<uint, ImmutableSolidColorBrush>();

        private DrawingContext Pen = null!;

        private static ImmutableSolidColorBrush Ink(uint Argb)
        {
            if (!Brushes.TryGetValue(Argb, out ImmutableSolidColorBrush? Brush))
                Brushes[Argb] = Brush = new ImmutableSolidColorBrush(Color.FromUInt32(Argb));

            return Brush;
        }

        private double FigureScale => CompanionView.DeviceScale(this, FigureZoom);
        private Point FigureOrigin => new Point(Math.Round(FigureCenter - CellWidth / 2.0 * FigureScale), Math.Round(FigureFloor - CellHeight * FigureScale));

        private Point ToFigure(Point Spot)
        {
            Point Origin = FigureOrigin;
            return new Point((Spot.X - Origin.X) / FigureScale, (Spot.Y - Origin.Y) / FigureScale - Headroom);
        }

        private void PaintFigure(DrawingContext Context)
        {
            if (Sheet == null || At >= End)
                return;

            Pen = Context;
            Point Origin = FigureOrigin;
            using (Context.PushRenderOptions(new RenderOptions { BitmapInterpolationMode = BitmapInterpolationMode.None, EdgeMode = EdgeMode.Aliased }))
            using (Context.PushTransform(Matrix.CreateTranslation(0, Headroom) * Matrix.CreateScale(FigureScale, FigureScale) * Matrix.CreateTranslation(Origin.X, Origin.Y)))
            {
                if (Season == Season.Ramadan)
                    PaintLantern();
                else
                    PaintStarPlay();
            }
        }

        private void Pose(int Row, int Column, double X = 0, double Y = 0)
        {
            Shown = (Column, Row, (int)Math.Round(X), (int)Math.Round(Y));
            Pen.DrawImage(Sheet!, new Rect(Column * CellWidth, Row * CellHeight, CellWidth, CellHeight),
                new Rect(Shown.X, Shown.Y - Headroom, CellWidth, CellHeight));
        }

        private void Box(double X, double Y, double Width, double Height, uint Argb)
        {
            Pen.FillRectangle(Ink(Argb), new Rect(Math.Round(X), Math.Round(Y), Math.Round(Width), Math.Round(Height)));
        }

        private void Glow(double X, double Y, double Radius)
        {
            if (Radius <= 0)
                return;

            RadialGradientBrush Light = new RadialGradientBrush
            {
                Center = RelativePoint.Center,
                GradientOrigin = RelativePoint.Center,
                RadiusX = RelativeScalar.Middle,
                RadiusY = RelativeScalar.Middle,
                GradientStops =
                {
                    new GradientStop(Color.FromUInt32(0x4FFFBD41), 0),
                    new GradientStop(Color.FromUInt32(0x23FDA33B), 0.45),
                    new GradientStop(Color.FromUInt32(0x00FDA33B), 1),
                },
            };
            Pen.FillRectangle(Light, new Rect(X - Radius, Y - Radius, 2 * Radius, 2 * Radius));
        }

        private static int Latest(int[] Times, double Now)
        {
            int Index = 0;
            while (Index + 1 < Times.Length && Times[Index + 1] <= Now)
                Index++;

            return Index;
        }

        private void PaintLantern()
        {
            double Now = Scene == Act.Leaving ? 10500 + At * 1.6 : At;
            int Frame = Calm ? LanternFrames : Math.Min(LanternFrames - 1, (int)(Now / LanternStep));
            Pose(Frame / LanternColumns, Frame % LanternColumns);
        }

        private void PaintStarPlay()
        {
            if (Scene != Act.Asking || At > 580 || Calm)
            {
                Box(18, 47, 30, 1, 0x8A0A1027);
                Box(21, 48, 24, 1, 0x600A0826);
            }

            switch (Scene)
            {
                case Act.Caught:
                    PaintCaught(At + Held);
                    return;
                case Act.Thanking:
                    PaintHug(At);
                    return;
                case Act.Returned:
                    if (At < PassLength && !Calm)
                        Pose(AskRow, 14);
                    else
                        PaintHug(At - PassLength);
                    return;
                case Act.Leaving:
                    Pose(Calm ? IdleRow : ByeRow, Calm ? 0 : Math.Min(7, (int)(At / 73)));
                    return;
            }

            if (Ready && Doing != Trick.None)
                PaintTrick(DoingFor);
            else if (Calm)
                Pose(IdleRow, 0);
            else
                PaintArrival(At);
        }

        private void PaintArrival(double Now)
        {
            if (Now >= WavesAt)
            {
                Pose(ByeRow, Math.Min(7, (int)((Now - WavesAt) / 73)));
            }
            else if (Now < 605)
            {
                double Part = Math.Clamp((Now - 165) / 440, 0, 1);
                Pose(WaveRow, LeapColumns[Math.Min(7, (int)(Part * 8))], -11 * (1 - Part), -14 * Part * (1 - Part) - 7 * (1 - Part));
            }
            else if (Now < 920)
            {
                Pose(LandRow, Math.Min(5, (int)((Now - 605) / 58)));
                int Dust = (int)((Now - 605) / 50);
                if (Dust < 4)
                {
                    Box(32 - (12 + Dust * 2), 47 - Dust, 4 - Dust, 1, 0xFF949FCE);
                    Box(32 + 12 + Dust * 2, 47 - Dust, 4 - Dust, 1, 0xFF949FCE);
                }
            }
            else if (Now < 1410)
            {
                double Part = (Now - 920) / 490;
                double X = 50 - 2 * Part;
                double Y = -7 + 25 * Part * Part;
                Glow(X, Y, 14);
                Pose(LookUpRow, 3);
                PaintStar(Math.Round(X) - 7, Math.Round(Y) - 7, 1);
            }
            else if (Now < SettledAt)
            {
                int Frame = Math.Min(7, (int)((Now - 1410) / 67));
                Glow(46, 18 + Math.Min(Frame, 3) * 5, 14);
                Pose(CatchRow, Frame);
            }
            else
            {
                double Tick = Now + Held;
                Glow(46, 32, 14 + Math.Round(2 * Math.Sin(Tick * 0.004)));
                Pose(OverStar ? SmileRow : IdleRow, (int)(Tick / 165) % 12);
            }
        }

        private void PaintHug(double Now)
        {
            if (Calm)
            {
                Pose(HugRow, 8);
                PaintHeart(HeartLeft, 9, 1);
                return;
            }

            if (FromHiding && Now < 215)
            {
                int Frame = Math.Min(9, (int)(Now / 23));
                if (Frame > 3)
                    Glow(45, 33, 12);
                Pose(PeekRow, Frame);
                return;
            }

            if (FromHiding)
                Now -= 215;

            int Column = Now >= 670 ? 8 + (int)((Now - 670) / 135) % 6 : Math.Min(8, (int)(Now / 75));
            Glow(32 + HugGlow[Math.Min(7, Column)], 35, 14);
            Pose(HugRow, Column);
            if (Now is < 390 or >= 2730)
                return;

            double Risen = Math.Clamp((Now - 390) / 400, 0, 1);
            double X = HeartLeft + Math.Round(Math.Sin(Now * 0.005));
            double Y = 6 + Math.Round(8 * (1 - Risen) * (1 - Risen) + Math.Cos(Now * 0.006));
            double Strength = Math.Clamp((2730 - Now) / 400, 0, 1);
            using (Pen.PushOpacity(Strength))
            {
                if (Risen < 0.26)
                    Box(X + 2, Y + 3, 3, 2, 0xFFFF5977);
                else
                    PaintHeart(X, Y, 1);
            }
        }

        // The hats need more room beside the head.
        private int HeartLeft => Season == Season.Classic ? 42 : 47;

        private void PaintTrick(double Now)
        {
            switch (Doing)
            {
                case Trick.Smile:
                    Glow(46, 32, 14);
                    Pose(SmileRow, 1);
                    return;

                case Trick.Hop:
                    int Hop = Calm ? 0 : Math.Min(10, (int)(Now / 56));
                    Glow(46, Hop is >= 3 and <= 5 ? 29 : 33, 14);
                    Pose(HopRow, Hop);
                    return;

                case Trick.Invite:
                    PaintOffer(Now);
                    return;
            }

            if (Calm)
            {
                Pose(Now < 2240 ? HideRow : PeekRow, Now < 2240 ? 13 : 9);
                return;
            }

            int Row = HideRow;
            int Column;
            if (Now < 1340)
            {
                Column = Latest(HideTimes, Now);
            }
            else if (Now < 1770)
            {
                Row = PeekRow;
                Column = 0;
                foreach ((int From, int Pose) in PeekTimes)
                {
                    if (Now >= From)
                        Column = Pose;
                }
            }
            else if (Now < 2130)
            {
                Column = Now < 1840 ? 10 : 13;
            }
            else
            {
                Row = PeekRow;
                Column = Math.Min(14, (int)((Now - 2130) / 82));
            }

            if (Row == HideRow && Column < 5)
                Glow(46, 33, 14 - Column * 2);
            if (Row == PeekRow && Column > 2)
                Glow(32 + Math.Min(14, 1 + Column * 2), 33, Math.Min(14, Column * 2));
            Pose(Row, Column);
        }

        private void PaintOffer(double Now)
        {
            double Pulse = Calm ? 1 : (1 + Math.Cos((Now - 460) * 0.009)) * 0.5;
            Glow(45, 35, Math.Round(14 + 4 * Pulse));
            Pose(OfferRow, Calm ? 6 : Math.Min(11, (int)(Now / 74)));
            if (Calm || Now > 285)
            {
                double Gap = Calm ? 0 : Math.Round(2 * (1 - Pulse));
                using (Pen.PushOpacity(Calm ? 1 : 0.65 + 0.35 * Pulse))
                {
                    Box(49 + Gap, 24 - Gap, 1, 3, 0xFFFFF9C1);
                    Box(50 + Gap, 23 - Gap, 1, 2, 0xFFFFDC69);
                    Box(53 + Gap, 26 - Gap, 2, 1, 0xFFFFF9C1);
                    Box(54 + Gap, 25 - Gap, 2, 1, 0xFFFFDC69);
                    Box(54 + Gap, 31, 3, 1, 0xFFFFF2AD);
                    Box(54 + Gap, 36 + Gap, 2, 1, 0xFFFFE776);
                }
            }

            for (int i = 0; i < 3; i++)
            {
                if (Calm || Now > 210 + 145 * i)
                    Box((Season == Season.Classic ? 43 : 48) + 4 * i, 14, 2, 2, 0xFFB9FFF6);
            }
        }

        private void PaintCaught(double Now)
        {
            if (Now < 1050)
            {
                Pose(EmptyHandRow, Calm ? 6 : Latest(EmptyHandTimes, Now));
                if (!Calm && Now is >= 210 and < 520)
                {
                    Box(46, 13, 1, 5, 0xFFFFDC72);
                    Box(46, 19, 1, 1, 0xFFFFF5BE);
                    Box(49, 15, 1, 3, 0xFFFFD674);
                    Box(50, 14, 1, 2, 0xFFFFF2BD);
                }
            }
            else if (Now < 1900)
            {
                Pose(SearchRow, Calm ? 4 : Latest(SearchTimes, Now - 1050));
            }
            else if (Now < 2890)
            {
                Pose(LostRow, Calm ? 8 : Math.Min(15, (int)((Now - 1900) / 62)));
            }
            else if (Now < 3810)
            {
                Pose(AskRow, Calm ? 7 : Math.Min(11, (int)((Now - 2890) / 76)));
                if (!Calm && Now is > 3000 and < 3620)
                {
                    double Y = 17 + Math.Floor(9 * Math.Pow((Now - 3000) / 620, 2));
                    Box(43, Y, 1, 4, 0xFF74C9FF);
                    Box(42, Y + 2, 3, 2, 0xFF74C9FF);
                    Box(43, Y + 2, 1, 1, 0xFFF4FFFF);
                }
            }
            else
            {
                double Phase = (Now - 3810) % 2170;
                Pose(AskRow, Calm ? 15 : Phase switch { < 285 => 11, < 925 => 12, < 991 => 13, < 1830 => 14, _ => 15 });
            }
        }

        private void PaintHeart(double X, double Y, double Size) => PaintShape(HeartShape, X, Y, Size);

        private void PaintStar(double X, double Y, double Size) => PaintShape(StarShape, X, Y, Size);

        private void PaintShape(string[] Shape, double X, double Y, double Size)
        {
            for (int Row = 0; Row < Shape.Length; Row++)
            {
                for (int Column = 0; Column < Shape[Row].Length; Column++)
                {
                    uint Argb = Shape[Row][Column] switch
                    {
                        'D' => 0xFFA9531E,
                        'H' => 0xFFFFEE8C,
                        'W' => 0xFFFFFCD6,
                        'Y' => 0xFFFFD547,
                        'G' => 0xFFFFAB25,
                        'L' => 0xFFE47A23,
                        'd' => 0xFFC33762,
                        'r' => 0xFFFF5977,
                        'h' => 0xFFFFD2AF,
                        _ => 0,
                    };
                    if (Argb != 0)
                        Pen.FillRectangle(Ink(Argb), new Rect(X + Column * Size, Y + Row * Size, Size, Size));
                }
            }
        }

        private void PaintPrize(DrawingContext Context)
        {
            bool Out = Scene == Act.Caught;
            if (!Out && (Scene != Act.Returned || At >= PassLength || Calm))
                return;

            Pen = Context;
            Point Hand = Out ? Pickup : new Point(46, 33);
            double Scale = FigureScale;
            double FromX = FigureOrigin.X + Hand.X * Scale;
            double FromY = FigureOrigin.Y + (Hand.Y + Headroom) * Scale;
            double Part = Calm ? 1 : Out ? Math.Clamp(At / 550, 0, 1) : 1 - Math.Clamp(At / PassLength, 0, 1);
            double Size = (Scale * StarShape.Length * (1 - Part) + 22 * Part) / StarShape.Length;
            double X = FromX + (189 - FromX) * Part;
            double Y = FromY + (112 - FromY) * Part - 160 * Part * (1 - Part);
            using (Context.PushTransform(Matrix.CreateTranslation(X - Size * StarShape.Length / 2, Y - Size * StarShape.Length / 2)))
                PaintStar(0, 0, Size);
        }

        private void PaintBack(DrawingContext Context)
        {
            (uint Light, uint Middle, uint Dark, double At) Rim = Season switch
            {
                Season.Christmas => (0xFFCCEFFD, 0xFF61B9D2, 0xFF345787, 0.38),
                Season.Halloween => (0xFFDCA4FF, 0xFF9459C4, 0xFF754482, 0.40),
                Season.Ramadan => (0xFFF7D995, 0xFFAC8752, 0xFF836340, 0.56),
                _ => (0xFF99A2DC, 0xFF566493, 0xFF3E4E86, 0.58),
            };
            (uint Near, uint Far, uint Spot, uint Edge, double X, double Y, double Width, double Height) Body = Season switch
            {
                Season.Christmas => (0xFF12344C, 0xFF0E1D36, 0xFF235674, 0xFF153249, 0.18, 0.58, 148, 123),
                Season.Halloween => (0xFF321E50, 0xFF1B1531, 0xFF69397C, 0xFF372057, 0.17, 0.52, 132, 105),
                Season.Ramadan => (0xFF143B46, 0xFF0C2138, 0xFF214859, 0xFF123349, 0.12, 0.36, 168, 180),
                _ => (0xFF1B2346, 0xFF121931, 0xFF2D3468, 0xFF1C244D, 0.17, 0.55, 140, 104),
            };

            Rect Whole = new Rect(0, 0, 440, 154);
            Context.DrawGeometry(Ink(0x77060B21), null, Cut(Whole.Translate(new Vector(0, 4)), 5));
            Context.DrawGeometry(Ink(0xFF0C1230), null, Cut(Whole, 5));
            Context.DrawGeometry(Down((Rim.Light, 0), (Rim.Middle, Rim.At), (Rim.Dark, 1)), null, Cut(Whole.Deflate(new Thickness(2, 2, 2, 3)), 4.5));
            Context.DrawGeometry(Season == Season.Ramadan ? Ink(0xFF40384B) : Down((0xFF2D3456, 0), (0xFF1A203F, 1)), null,
                Cut(Whole.Deflate(new Thickness(4, 4, 4, 7)), 4));

            Rect Inside = Whole.Deflate(new Thickness(5, 5, 5, 8));
            Geometry Shape = Cut(Inside, 3.75);
            Context.DrawGeometry(new LinearGradientBrush
            {
                StartPoint = new RelativePoint(0, 0, RelativeUnit.Relative),
                EndPoint = new RelativePoint(0.8, 1, RelativeUnit.Relative),
                GradientStops = { new GradientStop(Color.FromUInt32(Body.Near), 0), new GradientStop(Color.FromUInt32(Body.Far), 0.75) },
            }, null, Shape);
            Context.DrawGeometry(Round(Inside, Body.X, Body.Y, Body.Width, Body.Height, Body.Spot, Body.Edge), null, Shape);
            if (Season == Season.Ramadan)
            {
                uint Lit = (uint)Math.Clamp(LanternLight() * 255, 0, 255) << 24;
                Context.DrawGeometry(Round(Inside, 0.31, 0.58, 115, 103, Lit | 0xF39935, Lit / 2 & 0xFF000000 | 0xF39935), null, Shape);
            }
        }

        private double LanternLight()
        {
            double Now = Scene == Act.Leaving ? 10500 + At * 1.6 : At;
            if (Calm)
                return 0.16;

            double Flame = Now < 2420 ? 0.79 : Now < 4860 ? 0.1 : 0.96 * Smooth((Now - 4860) / 220);
            double Burst = Smooth((Now - 4860) / 285) * (1 - Smooth((Now - 5280) / 1610));
            return 0.04 + 0.14 * Flame + 0.43 * Burst;
        }

        private static double Smooth(double Part)
        {
            Part = Math.Clamp(Part, 0, 1);
            return Part * Part * (3 - 2 * Part);
        }

        private static LinearGradientBrush Down(params (uint Argb, double At)[] Stops)
        {
            LinearGradientBrush Brush = new LinearGradientBrush
            {
                StartPoint = new RelativePoint(0, 0, RelativeUnit.Relative),
                EndPoint = new RelativePoint(0, 1, RelativeUnit.Relative),
            };
            foreach ((uint Argb, double Offset) in Stops)
                Brush.GradientStops.Add(new GradientStop(Color.FromUInt32(Argb), Offset));

            return Brush;
        }

        private static RadialGradientBrush Round(Rect Inside, double X, double Y, double Width, double Height, uint Near, uint Middle)
        {
            RelativePoint Center = new RelativePoint(Inside.X + Inside.Width * X, Inside.Y + Inside.Height * Y, RelativeUnit.Absolute);
            return new RadialGradientBrush
            {
                Center = Center,
                GradientOrigin = Center,
                RadiusX = new RelativeScalar(Width, RelativeUnit.Absolute),
                RadiusY = new RelativeScalar(Height, RelativeUnit.Absolute),
                GradientStops =
                {
                    new GradientStop(Color.FromUInt32(Near), 0),
                    new GradientStop(Color.FromUInt32(Middle), 0.56),
                    new GradientStop(Color.FromUInt32(Middle & 0x00FFFFFF), 0.95),
                },
            };
        }

        private static Geometry Cut(Rect Bounds, double Step)
        {
            double Left = Bounds.Left, Top = Bounds.Top, Right = Bounds.Right, Bottom = Bounds.Bottom, Twice = 2 * Step;
            return new PolylineGeometry(new[]
            {
                new Point(Left, Top + Twice), new Point(Left + Step, Top + Twice), new Point(Left + Step, Top + Step), new Point(Left + Twice, Top + Step), new Point(Left + Twice, Top),
                new Point(Right - Twice, Top), new Point(Right - Twice, Top + Step), new Point(Right - Step, Top + Step), new Point(Right - Step, Top + Twice), new Point(Right, Top + Twice),
                new Point(Right, Bottom - Twice), new Point(Right - Step, Bottom - Twice), new Point(Right - Step, Bottom - Step), new Point(Right - Twice, Bottom - Step), new Point(Right - Twice, Bottom),
                new Point(Left + Twice, Bottom), new Point(Left + Twice, Bottom - Step), new Point(Left + Step, Bottom - Step), new Point(Left + Step, Bottom - Twice), new Point(Left, Bottom - Twice),
            }, true);
        }
    }
}
