using System.Text.RegularExpressions;
using Avalonia;

namespace BrovanGUI
{
    internal static class Program
    {
        [STAThread]
        public static int Main(string[] Args)
        {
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
