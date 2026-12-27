using System;
using Brovan.Core.Emulation.OS.SharedHelpers;
using Brovan.Core.Emulation.OS.Windows.RPC.Ports;

namespace Brovan.Core.Emulation.OS.Windows.Session
{
    // The age of a process is the only sign that tells a store from the game that it starts.
    internal sealed class BackgroundPlacement
    {
        private const int LookMilliseconds = 250;
        private const int DrewMilliseconds = 2000;

        private readonly HostProcessPlacement Host = HostProcessPlacement.CreateForHost();
        private long NextLook;

        internal int DelayMs => Host == null ? HostWorkDelay.Quiet : HostWorkDelay.Until(NextLook, Environment.TickCount64);

        internal void Service(BinaryEmulator Instance)
        {
            NextLook = Environment.TickCount64 + LookMilliseconds;
            Host.Update(IsBehindDrawingProgram(Instance));
        }

        private static bool IsBehindDrawingProgram(BinaryEmulator Instance)
        {
            SessionWindows Windows = Instance.WinHelper.SessionWindows;
            if (Windows == null || !Windows.TryGetFront(out ulong Front, out MemberIncarnation Owner))
                return false;

            if (Owner.Epoch <= GuestSession.OwnIncarnation.Epoch)
            {
                long Since = Instance.Frames.MillisecondsSinceFrame;
                if (Since < DrewMilliseconds)
                    Windows.NoteFrontDrew(Front, Environment.TickCount64 - Since);
                return false;
            }

            return Windows.FrontDrewWithin(Front, DrewMilliseconds) && !AudioSrvPortHandler.HasRunningStream(Instance);
        }
    }
}
