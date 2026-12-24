using Avalonia.Controls;
using Avalonia.Platform.Storage;

namespace BrovanGUI.Views
{
    public sealed class Dialogs
    {
        private readonly TopLevel Top;
        private IStorageFolder? LastFolder;

        public Dialogs(TopLevel Top)
        {
            this.Top = Top;
        }

        public Task<string?> PickProgramAsync(string Title)
        {
            return PickFileAsync(Title, "Programs", "*.exe", "*.msi", "*.elf", "*.bin", "*");
        }

        public async Task<string?> PickFileAsync(string Title, string Kind, params string[] Patterns)
        {
            FilePickerOpenOptions Options = new FilePickerOpenOptions
            {
                Title = Title,
                SuggestedStartLocation = await StartFolderAsync(),
                AllowMultiple = false,
                FileTypeFilter = new[]
                {
                    new FilePickerFileType(Kind) { Patterns = Patterns },
                    FilePickerFileTypes.All,
                },
            };

            IReadOnlyList<IStorageFile> Files = await Top.StorageProvider.OpenFilePickerAsync(Options);
            if (Files.Count == 0)
                return null;

            LastFolder = await Files[0].GetParentAsync();
            return Files[0].TryGetLocalPath();
        }

        public async Task<string?> PickFolderAsync(string Title)
        {
            IReadOnlyList<IStorageFolder> Folders = await Top.StorageProvider.OpenFolderPickerAsync(new FolderPickerOpenOptions
            {
                Title = Title,
                SuggestedStartLocation = await StartFolderAsync(),
                AllowMultiple = false,
            });

            return Folders.Count != 0 ? Folders[0].TryGetLocalPath() : null;
        }

        // The Windows dialog remembers its folder. The Linux ones open in the working directory.
        private async Task<IStorageFolder?> StartFolderAsync()
        {
            if (OperatingSystem.IsWindows())
                return null;

            string Home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            return LastFolder
                ?? await Top.StorageProvider.TryGetFolderFromPathAsync(Path.Combine(Home, "Downloads"))
                ?? await Top.StorageProvider.TryGetFolderFromPathAsync(Home);
        }
    }
}
