using System.Text.RegularExpressions;
using Avalonia;
using BrovanGUI.Models;

namespace BrovanGUI
{
    internal static class Program
    {
        private const int OtherLauncherMilliseconds = 15_000;
        private const int RetryMilliseconds = 200;

        [STAThread]
        public static int Main(string[] Args)
        {
            long Limit = Environment.TickCount64 + OtherLauncherMilliseconds;
            while (!LauncherInstance.Own(LibraryStore.Directory))
            {
                if (LauncherInstance.HandOver(LibraryStore.Directory, App.LaunchProfile(Args) ?? string.Empty))
                    return 0;

                if (Environment.TickCount64 >= Limit)
                {
                    LauncherInstance.TellNoAnswer();
                    return 1;
                }

                // The other launcher can be closing, and then the lock comes free.
                Thread.Sleep(RetryMilliseconds);
            }

            LauncherInstance.Serve(LibraryStore.Directory);

            try
            {
                return BuildAvaloniaApp().StartWithClassicDesktopLifetime(Args);
            }
            catch (Exception Error) when (OperatingSystem.IsLinux() && DesktopProblem(Error) is string Problem)
            {
                Console.Error.WriteLine(Problem);
                return 1;
            }
        }

        private static string? DesktopProblem(Exception Error)
        {
            string Text = Error.ToString();
            if (Text.Contains("XOpenDisplay failed", StringComparison.Ordinal))
                return "BrovanGUI needs a graphical desktop, and there is none here. In a terminal, use Brovan instead (./Brovan --help).";

            Match Missing = Regex.Match(Text, @"([^\s/]+\.so[.\d]*): cannot open shared object file");
            return Missing.Success
                ? "BrovanGUI needs the system library " + Missing.Groups[1].Value + ". Install it with your package manager, then start BrovanGUI again."
                : null;
        }

        public static AppBuilder BuildAvaloniaApp()
        {
            return AppBuilder.Configure<App>()
                .UsePlatformDetect()
                .With(new Win32PlatformOptions { RenderingMode = new[] { Win32RenderingMode.Software } })
                .With(new X11PlatformOptions { RenderingMode = new[] { X11RenderingMode.Software } })
                .WithInterFont()
                .LogToTrace();
        }
    }
}
