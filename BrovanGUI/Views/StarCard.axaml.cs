using System.Diagnostics;
using System.Runtime.InteropServices;
using Avalonia;
using Avalonia.Automation;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Interactivity;
using Avalonia.Media;
using Avalonia.Media.Imaging;
using Avalonia.Platform;
using BrovanGUI.Models;

namespace BrovanGUI.Views
{
    public sealed class PaintLayer : Control
    {
        public Action<DrawingContext>? Paint { get; set; }

        public override void Render(DrawingContext Context) => Paint?.Invoke(Context);
    }

    public partial class StarCard : UserControl
    {
        private enum Act
        {
            Asking,
            Thanking,
            Caught,
            Returned,
            Leaving,
        }

        private enum Trick
        {
            None,
            Smile,
            Hop,
            Invite,
            Hide,
        }

        private const int CellWidth = 64;
        private const int CellHeight = 72;
        private const int Headroom = 16;
        private const double FigureZoom = 3.125;
        private const double FigureCenter = 80;
        private const double FigureFloor = 155;

        private const double SettledAt = 1950;
        private const double WavesAt = 11000;
        private const double ExitLength = 465;
        private const double AsksBackAt = 3650;
        private const double PassLength = 430;

        private const double QuickVisit = 360;
        private const double ShortestVisit = 45;
        private const double VisitGap = 950;
        private const double OutsideMargin = 12;

        private const int LanternStep = 80;
        private const int LanternColumns = 16;
        private const int LanternFrames = 153;

        private static readonly double[] TrickLengths = { 0, 450, 620, 3700, 3390 };

        private readonly Season Season;
        private readonly bool Calm = !BrovanHost.AnimationsEnabled;
        private readonly Stopwatch Clock = Stopwatch.StartNew();
        private readonly TranslateTransform Slide = new TranslateTransform();
        private Bitmap? Sheet;
        private TopLevel? Host;
        private double Distance = 520;
        private bool Over;
        private bool ReachedByKey;

        private Act Scene;
        private double At;
        private double End;
        private double Held;
        private double LastStep;
        private bool FromHiding;
        private int SecondsAway;
        private Point Pickup;

        private Trick Doing;
        private double DoingFor;
        private Trick NextVisit = Trick.Smile;
        private bool TrickSpent;
        private bool Invited;
        private double? AimedSince;

        private bool OverStar;
        private int Feints;
        private double LastFeint = double.NegativeInfinity;
        private bool FeintByPointer;
        private double? EnteredAt;
        private bool EnteredDeep;
        private double? LeftAt;

        private (int Column, int Row, int X, int Y) Shown;

        public StarCard(Season Season)
        {
            this.Season = Season;
            InitializeComponent();
            RenderTransform = Slide;
            Back.Paint = PaintBack;
            Figure.Paint = PaintFigure;
            Prize.Paint = PaintPrize;

            Area.PointerEntered += (_, Event) => Over |= Event.Pointer.Type != PointerType.Touch;
            Area.PointerExited += (_, _) => Over = false;
            Area.AddHandler(GotFocusEvent, (_, Event) => ReachedByKey = Event.NavigationMethod is NavigationMethod.Tab or NavigationMethod.Directional);
            Area.AddHandler(LostFocusEvent, (_, _) => ReachedByKey = false);
            Star.PointerEntered += StarEntered;
            Star.PointerMoved += (_, Event) => NoteDepth(Event);
            Star.PointerExited += StarLeft;
            Star.AddHandler(PointerPressedEvent, (_, _) => ForgetFeints(), RoutingStrategies.Tunnel);
            Touch.PointerMoved += Chase;
            Touch.PointerExited += (_, _) => AimedSince = null;
            Touch.AddHandler(PointerPressedEvent, TouchPressed, RoutingStrategies.Tunnel);
            Touch.Click += (_, _) => Poke();

            if (Season == Season.Ramadan)
            {
                Greeting.IsVisible = true;
                Heading.IsVisible = Words.IsVisible = Star.IsVisible = false;
                AutomationProperties.SetName(Touch, "BB holds a Ramadan lantern. Press to light it.");
            }
        }

        public event Action? Starred;
        public event Action? Refused;
        public event Action? Finished;

        protected override void OnAttachedToVisualTree(VisualTreeAttachmentEventArgs Event)
        {
            base.OnAttachedToVisualTree(Event);
            Sheet = CompanionView.LoadSheet(Season switch
            {
                Season.Ramadan => "lantern",
                Season.Christmas => "poses_christmas",
                Season.Halloween => "poses_halloween",
                _ => "poses_classic",
            });
            Host = TopLevel.GetTopLevel(this);
            Host?.AddHandler(PointerMovedEvent, HostPointerMoved, RoutingStrategies.Tunnel, true);
            Distance = Width + Margin.Right + 28;
            Begin(Act.Asking);
            Host?.RequestAnimationFrame(Step);
        }

        protected override void OnDetachedFromVisualTree(VisualTreeAttachmentEventArgs Event)
        {
            base.OnDetachedFromVisualTree(Event);
            Host?.RemoveHandler(PointerMovedEvent, HostPointerMoved);
            Host = null;
            Sheet?.Dispose();
            Sheet = null;
        }

        public void Leave()
        {
            if (Scene == Act.Asking)
                Begin(Act.Leaving);
            else if (Scene != Act.Leaving)
                At = Math.Max(At, End - ExitLength);
        }

        private void Begin(Act Next)
        {
            FromHiding = Next == Act.Thanking && Doing == Trick.Hide && DoingFor is >= 280 and < 2650;
            Scene = Next;
            At = 0;
            Held = 0;
            End = Next switch
            {
                Act.Asking => 12000,
                Act.Thanking => 4000,
                Act.Caught => 10000,
                Act.Returned => 5000,
                _ => 1000,
            };
            // When the star is pulled, make sure BB's animation doesn't hang.
            Doing = Trick.None;
            DoingFor = 0;
            NextVisit = Trick.Smile;
            TrickSpent = false;
            Invited = false;
            AimedSince = null;
            OverStar = false;
            ForgetFeints();
            LastStep = Clock.Elapsed.TotalMilliseconds;
            Refresh();
        }

        private void Step(TimeSpan Time)
        {
            if (Host == null)
                return;

            double Now = Clock.Elapsed.TotalMilliseconds;
            double Passed = Math.Clamp(Now - LastStep, 0, 80);
            LastStep = Now;

            double Before = At;
            bool Engaged = Over || ReachedByKey;
            bool Waits = Doing >= Trick.Invite
                || Scene == Act.Asking && Season != Season.Ramadan && Before is >= SettledAt and < WavesAt && Engaged
                || Scene == Act.Caught && Before >= AsksBackAt && Before < End - ExitLength && Engaged;
            if (Waits)
                Held += Passed;
            else
                At = Math.Min(End, Before + Passed);

            ContinueTrick(Passed, Before);
            if (At >= End)
            {
                Finished?.Invoke();
                return;
            }

            Refresh();
            Host.RequestAnimationFrame(Step);
        }

        private void Refresh()
        {
            double Arriving = Scene == Act.Asking ? Math.Clamp((At - 120) / 570, 0, 1) - 1 : 0;
            double Arrived = 1 + 2.19 * Math.Pow(Arriving, 3) + 1.19 * Math.Pow(Arriving, 2);
            double Leaving = Math.Clamp((At - End + ExitLength) / ExitLength, 0, 1);
            Slide.X = Calm ? 0 : Distance * (1 - Arrived) + Distance * Math.Pow(Leaving, 3);

            if (Season != Season.Ramadan)
                RefreshWords();
            else
                Back.InvalidateVisual();

            Figure.InvalidateVisual();
            Prize.InvalidateVisual();
        }

        private void RefreshWords()
        {
            bool Settled = Scene == Act.Asking && At is >= SettledAt and < WavesAt;
            bool Hiding = Settled && Doing == Trick.Hide;
            bool Inviting = Settled && Doing == Trick.Invite;
            bool Passing = Scene == Act.Returned && At < PassLength && !Calm;

            (string Title, string Line) = Scene switch
            {
                Act.Thanking => ("A star for me?!", Season switch
                {
                    Season.Christmas => "It goes right on top!",
                    Season.Halloween => "My favorite treat!",
                    _ => "I\u2019m keeping this one.",
                }),
                Act.Caught => At switch
                {
                    < 510 => (string.Empty, string.Empty),
                    < 1050 => ("You caught it!", string.Empty),
                    < 1900 => ("You caught it!", "Wait. Where\u2019d it go?"),
                    < 2890 => ("You caught it!", "Star not found."),
                    < AsksBackAt => ("I let you win.", string.Empty),
                    _ => ("I let you win.", "\u2026can I have it back?"),
                },
                Act.Returned when Passing => ("There you are!", string.Empty),
                Act.Returned => ("I missed you.", SecondsAway < 100 ? "It\u2019s been " + SecondsAway + " whole seconds." : "It\u2019s been ages."),
                _ when Hiding => ("Oh, we\u2019re doing this?", "My turn."),
                _ when Inviting => ("Think you\u2019re quick?", "Catch my star!"),
                _ => ("Psst\u2026 enjoying Brovan?", Season switch
                {
                    Season.Christmas => "My tree needs a star.",
                    Season.Halloween => "Trick or treat? I take stars.",
                    _ => "I collect stars, you know.",
                }),
            };
            Heading.Text = Title;
            Words.Text = Line;
            Words.Foreground = Scene == Act.Caught && At is >= 1900 and < 2890 ? FaultText : Inviting ? InviteText : PlainText;

            Star.IsVisible = Scene is Act.Asking or Act.Leaving;
            Score.IsVisible = Scene == Act.Caught && At is >= 510 and < AsksBackAt;
            Give.IsVisible = Scene == Act.Caught && At >= AsksBackAt;
            Thanks.IsVisible = Scene == Act.Thanking || Scene == Act.Returned && !Passing;
        }

        private static readonly IBrush PlainText = new SolidColorBrush(Color.FromRgb(0xCB, 0xD5, 0xEF)).ToImmutable();
        private static readonly IBrush InviteText = new SolidColorBrush(Color.FromRgb(0xFF, 0xE7, 0x90)).ToImmutable();
        private static readonly IBrush FaultText = new SolidColorBrush(Color.FromRgb(0xFF, 0xA5, 0x8D)).ToImmutable();

        private void StarClick(object? Sender, RoutedEventArgs Event)
        {
            if (Scene != Act.Asking)
                return;

            Starred?.Invoke();
            Begin(Act.Thanking);
        }

        private void GiveClick(object? Sender, RoutedEventArgs Event)
        {
            if (Scene != Act.Caught || At < AsksBackAt)
                return;

            SecondsAway = Math.Max(1, (int)Math.Round((At + Held) / 1000));
            Begin(Act.Returned);
        }

        private void ShutClick(object? Sender, RoutedEventArgs Event) => Refuse();

        public void Refuse()
        {
            if (Scene == Act.Asking && Season != Season.Ramadan)
                Refused?.Invoke();

            Leave();
        }

        private bool Ready => Season != Season.Ramadan && Scene == Act.Asking && At is >= SettledAt and < WavesAt;

        private void Perform(Trick Next)
        {
            Doing = Next;
            DoingFor = 0;
            AimedSince = null;
            if (Next == Trick.Hide)
                TrickSpent = true;
            if (Next >= Trick.Invite)
                ForgetFeints();
        }

        private void Greet()
        {
            if (Doing >= Trick.Invite)
                return;

            Perform(NextVisit);
            NextVisit = NextVisit == Trick.Smile ? Trick.Hop : Trick.Smile;
        }

        private void ContinueTrick(double Passed, double Before)
        {
            if (Scene != Act.Asking || Doing == Trick.None || Before < SettledAt)
                return;

            DoingFor += Passed;
            if (Doing == Trick.Invite && (Invited && DoingFor >= (Calm ? 2250 : 1150) || AimedSince is double Since && DoingFor - Since >= (Calm ? 560 : 120)))
                Perform(Trick.Hide);
            else if (DoingFor >= TrickLengths[(int)Doing])
                Doing = Trick.None;
        }

        private void Feint(bool ByPointer, double Now)
        {
            if (!Ready || TrickSpent || Doing >= Trick.Invite)
                return;

            if (FeintByPointer != ByPointer || Now - LastFeint > VisitGap)
                Feints = 0;

            LastFeint = Now;
            FeintByPointer = ByPointer;
            if (++Feints == 3)
            {
                Invited = !ByPointer;
                Perform(Trick.Invite);
            }
        }

        private void ForgetFeints()
        {
            Feints = 0;
            LastFeint = double.NegativeInfinity;
            EnteredAt = null;
            LeftAt = null;
        }

        private void StarEntered(object? Sender, PointerEventArgs Event)
        {
            if (Event.Pointer.Type == PointerType.Touch || OverStar)
                return;

            OverStar = true;
            if (!Ready || Doing >= Trick.Invite || Event.Properties.IsLeftButtonPressed)
                return;

            Greet();
            if (TrickSpent)
                return;

            double Now = Clock.Elapsed.TotalMilliseconds;
            if (LeftAt != null || !FeintByPointer || Now - LastFeint > VisitGap)
                ForgetFeints();

            EnteredAt = Now;
            EnteredDeep = false;
            NoteDepth(Event);
        }

        private void NoteDepth(PointerEventArgs Event)
        {
            Point Spot = Event.GetPosition(Star);
            if (Math.Min(Math.Min(Spot.X, Star.Bounds.Width - Spot.X), Math.Min(Spot.Y, Star.Bounds.Height - Spot.Y)) >= 5.7)
                EnteredDeep = true;
        }

        private void StarLeft(object? Sender, PointerEventArgs Event)
        {
            if (Event.Pointer.Type == PointerType.Touch)
                return;

            OverStar = false;
            if (EnteredAt is not double Entered)
                return;

            EnteredAt = null;
            double Now = Clock.Elapsed.TotalMilliseconds;
            if (!Ready || !EnteredDeep || Event.Properties.IsLeftButtonPressed || Now - Entered is < ShortestVisit or > QuickVisit)
            {
                ForgetFeints();
                return;
            }

            LeftAt = Now;
            HostPointerMoved(Sender, Event);
        }

        private void HostPointerMoved(object? Sender, PointerEventArgs Event)
        {
            if (LeftAt is not double Left)
                return;

            double Now = Clock.Elapsed.TotalMilliseconds;
            if (Now - Left > 250 || Event.Properties.IsLeftButtonPressed || !Ready)
            {
                ForgetFeints();
                return;
            }

            Point Spot = Event.GetPosition(Star);
            double Gap = Math.Max(Math.Max(-Spot.X, Spot.X - Star.Bounds.Width), Math.Max(-Spot.Y, Spot.Y - Star.Bounds.Height));
            if (Gap < OutsideMargin)
                return;

            LeftAt = null;
            Feint(true, Now);
        }

        private void Poke()
        {
            if (Season == Season.Ramadan)
            {
                if (Scene == Act.Asking && At is > 7000 and < 10500)
                    At = Calm ? 6400 : 2310;
                return;
            }

            if (!Ready || Doing == Trick.Hide)
                return;

            if (Doing == Trick.Invite)
            {
                Perform(Trick.Hide);
                return;
            }

            Greet();
            Feint(false, Clock.Elapsed.TotalMilliseconds);
        }

        private void Chase(object? Sender, PointerEventArgs Event)
        {
            if (!Ready || Doing != Trick.Invite || DoingFor < 300 || Event.Pointer.Type == PointerType.Touch)
                return;

            Point Spot = ToFigure(Event.GetPosition(Area));
            if (Math.Abs(Spot.X - 45) <= 8 && Math.Abs(Spot.Y - 35) <= 8)
                AimedSince ??= DoingFor;
            else
                AimedSince = null;
        }

        private void TouchPressed(object? Sender, PointerPressedEventArgs Event)
        {
            if (!Ready || !Event.Properties.IsLeftButtonPressed || StarInReach() is not Rect Reach)
                return;

            bool Finger = Event.Pointer.Type == PointerType.Touch;
            Point Spot = ToFigure(Event.GetPosition(Area));
            if (!Reach.Inflate(Finger ? 2 : 0).Contains(Spot) || !TouchesStar(Spot, Finger ? 3 : 1))
                return;

            Pickup = Reach.Center;
            Event.Handled = true;
            Begin(Act.Caught);
        }

        private Rect? StarInReach()
        {
            if (Doing == Trick.Invite)
                return DoingFor < 148 && !Calm ? Around(46, 32) : Around(45, 35);

            if (Doing != Trick.Hide || Calm)
                return null;

            return DoingFor switch
            {
                < 90 => Around(46, 33),
                < 228 => Around(47, 32),
                < 270 => Around(45, 35),
                < 310 => Around(43, 37),
                >= 1395 and < 1650 => new Rect(39, 29, 8, 12),
                _ => null,
            };
        }

        private static Rect Around(double X, double Y) => new Rect(X - 8, Y - 8, 16, 16);

        private bool TouchesStar(Point Spot, int Radius)
        {
            if (Sheet == null)
                return false;

            int Left = Math.Max(0, (int)Math.Floor(Spot.X) - Shown.X - Radius);
            int Top = Math.Max(0, (int)Math.Floor(Spot.Y) - Shown.Y + Headroom - Radius);
            int Right = Math.Min(CellWidth, Left + 2 * Radius + 1);
            int Bottom = Math.Min(CellHeight, Top + 2 * Radius + 1);
            if (Right <= Left || Bottom <= Top)
                return false;

            byte[] Pixels = new byte[(Right - Left) * (Bottom - Top) * 4];
            GCHandle Pin = GCHandle.Alloc(Pixels, GCHandleType.Pinned);
            try
            {
                Sheet.CopyPixels(new PixelRect(Shown.Column * CellWidth + Left, Shown.Row * CellHeight + Top, Right - Left, Bottom - Top),
                    Pin.AddrOfPinnedObject(), Pixels.Length, (Right - Left) * 4);
            }
            finally
            {
                Pin.Free();
            }

            bool RedFirst = Sheet.Format == PixelFormats.Rgba8888;
            for (int i = 0; i < Pixels.Length; i += 4)
            {
                int Red = Pixels[RedFirst ? i : i + 2];
                int Blue = Pixels[RedFirst ? i + 2 : i];
                if (Pixels[i + 3] == 255 && Array.IndexOf(StarInks, Red << 16 | Pixels[i + 1] << 8 | Blue) >= 0)
                    return true;
            }

            return false;
        }

        private static readonly int[] StarInks = { 0xA9531E, 0xFFFCD6, 0xFFEE8C, 0xFFD547, 0xFFAB25, 0xE47A23 };
    }
}
