using System;
using System.Collections.Generic;
using System.Reflection;
using System.Threading;
using Brovan.Core.Emulation.OS.SharedHelpers;
using Xunit;

namespace Brovan.Tests;

public sealed class PresenterRepaintTests
{
    private const ulong Window = 0x10010;

    internal interface IHostWindow : ITopLevelWindow, IBackingStoreTarget
    {
    }

    // Keeps what is set, and does nothing else.
    internal class HostWindow : DispatchProxy
    {
        private readonly Dictionary<string, object?> Values = new();

        protected override object? Invoke(MethodInfo? Method, object?[]? Arguments)
        {
            string Name = Method!.Name;
            lock (Values)
            {
                if (Name.StartsWith("set_", StringComparison.Ordinal))
                    Values[Name.Substring(4)] = Arguments![0];
                else if (Name.StartsWith("get_", StringComparison.Ordinal) && Values.TryGetValue(Name.Substring(4), out object? Value))
                    return Value;
            }

            return Method.ReturnType.IsValueType && Method.ReturnType != typeof(void) ? Activator.CreateInstance(Method.ReturnType) : null;
        }
    }

    private sealed class HostDisplay : IDisplayConnection, ITopLevelWindowHost
    {
        private readonly SemaphoreSlim Woken = new(0);
        internal readonly IHostWindow Shown = DispatchProxy.Create<IHostWindow, HostWindow>();

        public bool IsConnected => true;

        public IntPtr NativeHandle => 1;

        public bool TopLevelsAvailable => true;

        public bool SupportsLayered => false;

        public bool SupportsClientSurfaces => false;

        public bool SupportsOverlay => false;

        public IWindow CreateWindow(WindowOptions options) => Shown;

        public void PumpEvents()
        {
        }

        public void WaitForEvents(int timeoutMilliseconds) => Woken.Wait(timeoutMilliseconds);

        public void Wake() => Woken.Release();

        public void UseTopLevels()
        {
        }

        public bool TryCreateTopLevel(in TopLevelFrame frame, ITopLevelWindow owner, out ITopLevelWindow window)
        {
            window = Shown;
            return true;
        }

        public void Restack(ReadOnlySpan<ITopLevelWindow> topToBottom)
        {
        }

        public void Dispose()
        {
        }
    }

    [Fact]
    public void AWindowThatASwapchainDrawsHasPixelsNoStoreHas()
    {
        HostDisplay Display = new HostDisplay();
        using GuiThreadManager Gui = new GuiThreadManager(() => Display, null);
        Gui.EnqueueTopLevel(new TopLevelFrame { Window = Window, Visible = true, ClientWidth = 64, ClientHeight = 64 });
        Gui.EnsurePresentationHandle(Window, Window, out object Hold);
        Assert.NotNull(Hold);
        Assert.False(Display.Shown.HasUnstoredPixels);
        Gui.BeginPresentation(Hold);
        Assert.True(Display.Shown.HasUnstoredPixels);
        Gui.ReleaseTopLevelHold(Hold);
    }
}
