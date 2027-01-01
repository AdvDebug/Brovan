using System.Globalization;
using System.Runtime.InteropServices;
using BrovanGUI.Models;

namespace BrovanGUI.ViewModels
{
    public sealed class SettingsScope
    {
        private readonly Dictionary<string, string> Values;
        private readonly Func<string, string> Fallback;
        private readonly Action Changed;

        public SettingsScope(Dictionary<string, string> Values, Func<string, string> Fallback, Action Changed)
        {
            this.Values = Values;
            this.Fallback = Fallback;
            this.Changed = Changed;
        }

        public string? Get(string Key)
        {
            return Values.TryGetValue(Key, out string? Value) ? Value : null;
        }

        public string Effective(string Key)
        {
            return Get(Key) ?? Fallback(Key);
        }

        public void Set(string Key, string? Value)
        {
            if (Value == null)
                Values.Remove(Key);
            else
                Values[Key] = Value;

            Changed();
        }
    }

    public sealed class Choice
    {
        public Choice(string Value, string Label, bool IsEnabled = true)
        {
            this.Value = Value;
            this.Label = Label;
            this.IsEnabled = IsEnabled;
        }

        public string Value { get; }
        public string Label { get; }
        public bool IsEnabled { get; }
    }

    public abstract class SettingRow : ObservableObject
    {
        private bool Overridden;

        protected SettingRow(SettingEntry Entry, SettingsScope Scope)
        {
            this.Entry = Entry;
            this.Scope = Scope;
            Label = SettingLabels.Label(Entry.Key);
            Help = SettingLabels.ShortHelp(Entry.Key) ?? Entry.Help;
            FullHelp = Help == Entry.Help ? null : Entry.Help;
            ResetCommand = new RelayCommand(() =>
            {
                Scope.Set(Key, null);
                Refresh();
            });
        }

        public SettingEntry Entry { get; }
        protected SettingsScope Scope { get; }
        public string Key => Entry.Key;
        public string Label { get; }
        public string Help { get; protected set; }
        public string? FullHelp { get; }
        public RelayCommand ResetCommand { get; }
        protected bool Loading { get; private set; }

        public bool IsOverridden
        {
            get => Overridden;
            private set => Set(ref Overridden, value);
        }

        public string? ApplyNote => SettingLabels.BackendNote(Key, Scope.Effective(BrovanHost.BackendKey))
            ?? (Key == "net.allow" && Scope.Effective("net.mode").Trim().ToLowerInvariant() == "full" ? "No effect with full access" : null);
        public bool IsInactive => ApplyNote != null;

        public void Refresh()
        {
            Loading = true;
            try
            {
                IsOverridden = Scope.Get(Key) != null;
                Load(Scope.Effective(Key));
            }
            finally
            {
                Loading = false;
            }

            RefreshNote();
        }

        public void RefreshNote()
        {
            Raise(nameof(ApplyNote));
            Raise(nameof(IsInactive));
        }

        protected abstract void Load(string Text);

        protected void Store(string Text)
        {
            if (Loading)
                return;

            Scope.Set(Key, Text);
            IsOverridden = true;
        }

        private const string CoresKey = SettingLabels.CoresKey;

        private static Choice[] CoreChoices()
        {
            int Processors = Environment.ProcessorCount;
            Choice[] Items = new Choice[Processors + 1];
            Items[0] = new Choice("0", "Automatic");
            for (int i = 1; i <= Processors; i++)
                Items[i] = new Choice(i.ToString(CultureInfo.InvariantCulture), CoreText(i.ToString(CultureInfo.InvariantCulture)));

            return Items;
        }

        protected static string CoreText(string Count) => Count == "1" ? "1 core" : Count + " cores";

        public static SettingRow Create(SettingEntry Entry, SettingsScope Scope, MainViewModel Owner)
        {
            SettingRow Row = Entry.Type switch
            {
                "boolean" => new ToggleRow(Entry, Scope),
                "choice" => new ChoiceRow(Entry, Scope, Owner.Setup.HypervisorAvailable),
                "integer" when Entry.Key == CoresKey => new ChoiceRow(Entry, Scope, CoreChoices()),
                "integer" or "real" => new NumberRow(Entry, Scope),
                "list" => new ListRow(Entry, Scope),
                _ => new TextRow(Entry, Scope, Owner),
            };

            Row.Refresh();
            return Row;
        }
    }

    public sealed class ToggleRow : SettingRow
    {
        private bool On;

        public ToggleRow(SettingEntry Entry, SettingsScope Scope) : base(Entry, Scope)
        {
        }

        public bool IsOn
        {
            get => On;
            set
            {
                if (Set(ref On, value))
                    Store(value ? "true" : "false");
            }
        }

        protected override void Load(string Text)
        {
            IsOn = Text.Trim().ToLowerInvariant() is "true" or "1" or "on" or "yes";
        }
    }

    public sealed class ChoiceRow : SettingRow
    {
        private Choice? Selected;

        public ChoiceRow(SettingEntry Entry, SettingsScope Scope, Choice[] Items) : base(Entry, Scope)
        {
            Choices = Items;
        }

        public ChoiceRow(SettingEntry Entry, SettingsScope Scope, bool HypervisorAvailable) : base(Entry, Scope)
        {
            string[] Values = Entry.Values ?? Array.Empty<string>();
            Choice[] Items = new Choice[Values.Length];
            for (int i = 0; i < Items.Length; i++)
            {
                string Value = Values[i];
                bool Enabled = SettingLabels.ChoiceAvailable(Entry.Key, Value, HypervisorAvailable);
                string Label = SettingLabels.ChoiceLabel(Entry.Key, Value);
                Items[i] = new Choice(Value, Enabled ? Label : Label + " (unavailable)", Enabled);
            }

            Choices = Items;
        }

        public Choice[] Choices { get; private set; }

        public Choice? SelectedChoice
        {
            get => Selected;
            set
            {
                if (Set(ref Selected, value) && value != null)
                    Store(value.Value);
            }
        }

        protected override void Load(string Text)
        {
            foreach (Choice Item in Choices)
            {
                if (string.Equals(Item.Value, Text.Trim(), StringComparison.OrdinalIgnoreCase))
                {
                    SelectedChoice = Item;
                    return;
                }
            }

            if (Text.Trim().Length == 0)
            {
                SelectedChoice = Choices.Length != 0 ? Choices[0] : null;
                return;
            }

            // A program still gets the stored value, for example more cores than this computer has.
            string Label = Key == SettingLabels.CoresKey ? CoreText(Text.Trim()) : SettingLabels.ChoiceLabel(Key, Text.Trim());
            Choice Stored = new Choice(Text.Trim(), Label + " (unavailable)", false);
            Choices = Choices.Append(Stored).ToArray();
            Raise(nameof(Choices));
            SelectedChoice = Stored;
        }
    }

    public sealed class NumberRow : SettingRow
    {
        private decimal? Value;

        public NumberRow(SettingEntry Entry, SettingsScope Scope) : base(Entry, Scope)
        {
            IsInteger = Entry.Type == "integer";
            Minimum = (decimal)(Entry.Min ?? (IsInteger ? 0 : 0.0));
            Maximum = (decimal)(Entry.Max ?? 1000000000);
            Increment = IsInteger ? 1 : 0.05m;
            FormatString = IsInteger ? "0" : "0.##";
        }

        public bool IsInteger { get; }
        public decimal Minimum { get; }
        public decimal Maximum { get; }
        public decimal Increment { get; }
        public string FormatString { get; }

        public decimal? NumberValue
        {
            get => Value;
            set
            {
                if (Set(ref Value, value) && value.HasValue)
                    Store(value.Value.ToString(FormatString, CultureInfo.InvariantCulture));
            }
        }

        protected override void Load(string Text)
        {
            NumberValue = decimal.TryParse(Text, NumberStyles.Float, CultureInfo.InvariantCulture, out decimal Parsed) ? Parsed : 0;
        }
    }

    public sealed class TextRow : SettingRow
    {
        private string Text = string.Empty;

        public TextRow(SettingEntry Entry, SettingsScope Scope, MainViewModel Owner) : base(Entry, Scope)
        {
            IsPath = Entry.Key.EndsWith("dir", StringComparison.OrdinalIgnoreCase);
            if (IsPath)
            {
                BrowseCommand = new AsyncCommand(async () =>
                {
                    string? Picked = await Owner.Dialogs.PickFolderAsync(Label);
                    if (Picked != null)
                        TextValue = Picked;
                }, Owner.ReportError);
            }
        }

        public bool IsPath { get; }
        public AsyncCommand? BrowseCommand { get; }

        public string TextValue
        {
            get => Text;
            set
            {
                if (Set(ref Text, value ?? string.Empty))
                    Store(Text);
            }
        }

        protected override void Load(string Value)
        {
            TextValue = Value;
        }
    }

    public sealed class ListRow : SettingRow
    {
        private string Text = string.Empty;

        public ListRow(SettingEntry Entry, SettingsScope Scope) : base(Entry, Scope)
        {
            Help = (Help.Length == 0 ? string.Empty : Help + " ") + "One per line.";
            Placeholder = Entry.Key == "net.allow" ? "e.g. 192.168.1.20" : "None";
        }

        public string Placeholder { get; }

        public string TextValue
        {
            get => Text;
            set
            {
                if (Set(ref Text, value ?? string.Empty))
                    Store(Text.Replace("\r\n", "\n"));
            }
        }

        protected override void Load(string Value)
        {
            TextValue = Value;
        }
    }

    public enum StatusKind
    {
        None,
        Good,
        Warn,
        Bad,
    }

    public sealed class CategoryViewModel : ObservableObject
    {
        private bool Expanded;

        public CategoryViewModel(string Title, List<SettingRow> Rows, bool IsCollapsible = false)
        {
            this.Title = Title;
            this.Rows = Rows;
            this.IsCollapsible = IsCollapsible;
            Expanded = !IsCollapsible || ChangedCount != 0;
            ToggleCommand = new RelayCommand(() => IsExpanded = !IsExpanded);
            ResetAllCommand = new RelayCommand(() =>
            {
                foreach (SettingRow Row in Rows)
                {
                    if (Row.IsOverridden)
                        Row.ResetCommand.Execute(null);
                }
            });

            foreach (SettingRow Row in Rows)
            {
                Row.PropertyChanged += (_, Event) =>
                {
                    if (Event.PropertyName != nameof(SettingRow.IsOverridden))
                        return;

                    Raise(nameof(HasChanges));
                    Raise(nameof(ChangedText));
                    Raise(nameof(ShowHeaderBar));
                };
            }
        }

        public string Title { get; }
        public List<SettingRow> Rows { get; }
        public RelayCommand ResetAllCommand { get; }
        public RelayCommand ToggleCommand { get; }
        public bool IsCollapsible { get; }
        public string ToggleLabel => Expanded ? "Hide settings" : "Show settings";
        public string CountText => Rows.Count + " settings";
        public bool ShowHeaderBar => HasChanges && !Expanded;
        public string Summary
        {
            get
            {
                const int Named = 2;
                List<string> Names = new List<string>();
                for (int i = 0; i < Rows.Count && i < Named; i++)
                {
                    string Label = Rows[i].Label;
                    Names.Add(i == 0 || Label.Length == 0 ? Label : char.ToLowerInvariant(Label[0]) + Label.Substring(1));
                }

                string Text = string.Join(", ", Names);
                return Rows.Count > Named ? Text + " and " + (Rows.Count - Named) + " more" : Text;
            }
        }

        public bool IsExpanded
        {
            get => Expanded;
            set
            {
                if (!Set(ref Expanded, value))
                    return;

                Raise(nameof(ToggleLabel));
                Raise(nameof(ShowHeaderBar));
            }
        }
        public bool HasChanges => ChangedCount != 0;
        public string ChangedText => ChangedCount + " changed";

        private int ChangedCount
        {
            get
            {
                int Count = 0;
                foreach (SettingRow Row in Rows)
                {
                    if (Row.IsOverridden)
                        Count++;
                }

                return Count;
            }
        }
    }

    // A key with no entry here still renders, from its own name.
    public static class SettingLabels
    {
        public const string CoresKey = "backend.cores";

        private static bool OnArm => RuntimeInformation.ProcessArchitecture == Architecture.Arm64;

        private static readonly string[] CategoryOrder = { "backend", "graphics", "platform", "network", "input", "diagnostics" };

        // Keys with no meaning for a user to change.
        private static readonly string[] Hidden = { "backend.quick" };

        private static readonly string[] Advanced = OnArm
            ? new[] { "backend.guest-kernel", "backend.hooks", "jit.cache", "jit.cache-dir", "jit.stats", "log.silent" }
            : new[] { "backend.guest-kernel", "backend.hooks", "backend.contain", "backend.x87", "jit.cache", "jit.cache-dir", "jit.stats", "log.silent" };

        public static string? BackendNote(string Key, string Backend)
        {
            bool Hypervisor = Backend.Trim().ToLowerInvariant() is "whp" or "kvm";
            if (Key.StartsWith("jit.", StringComparison.Ordinal))
                return Hypervisor ? "Unicorn only" : null;

            if (Key is "backend.guest-kernel")
                return Hypervisor ? null : "Hypervisor only";

            if (Key is "backend.contain" or "backend.x87")
                return string.Equals(Backend.Trim(), "fex", StringComparison.OrdinalIgnoreCase) ? null : "FEX only";

            return null;
        }

        public static string Label(string Key)
        {
            switch (Key)
            {
                case "backend.kind": return "Backend";
                case "backend.smp": return "Run threads in parallel";
                case "backend.cores": return "Cores";
                case "backend.hooks": return "Instrumentation hooks";
                case "jit.cache": return "Keep translated code between runs";
                case "jit.cache-dir": return "Code cache folder";
                case "jit.stats": return "Print code cache statistics";
                case "graphics.relax-vulkan": return "Relaxed Vulkan features";
                case "graphics.render-scale": return "Render scale";
                case "graphics.upscaler": return "Upscaling filter";
                case "graphics.show-fps": return "Show FPS";
                case "graphics.d3d": return "Direct3D 8 to 11";
                case "graphics.d3d12": return "Direct3D 12";
                case BrovanHost.LowMemoryKey: return "Low memory mode";
                case "net.mode": return "Network access";
                case "net.allow": return "Allowed addresses";
                case "log.silent": return "Show only the program's output";
            }

            int Dot = Key.LastIndexOf('.');
            string Tail = (Dot >= 0 ? Key.Substring(Dot + 1) : Key).Replace('-', ' ');
            return Tail.Length == 0 ? Key : char.ToUpperInvariant(Tail[0]) + Tail.Substring(1);
        }

        public static string? ShortHelp(string Key) => Key switch
        {
            "backend.cores" => "How many threads of the program run at once.",
            "backend.smp" => "Run several threads of the program at the same time.",
            "backend.x87" => "How FEX computes old x87 floating point. Reduced is much faster, full keeps all 80 bits.",
            "graphics.relax-vulkan" => "Some games need it to start, but may draw wrongly.",
            "graphics.render-scale" => "Below 1 the program gets a smaller screen. Faster, less sharp.",
            "graphics.upscaler" => "Applies below native render scale. FSR 1 uses bilinear below 50%.",
            "graphics.d3d" => "DXVK or Windows. Auto picks for each program.",
            "graphics.d3d12" => "Auto turns it on for a program that does not start without it.",
            _ => null,
        };

        public static string ChoiceLabel(string Key, string Value)
        {
            switch (Key, Value)
            {
                case ("backend.kind", "unicorn"): return "Unicorn (software)";
                case ("backend.kind", "whp"): return "Windows Hypervisor";
                case ("backend.kind", "kvm"): return "KVM hypervisor";
                case ("backend.kind", "fex"): return "FEX";
                case ("graphics.upscaler", "auto"): return "Auto (edge-aware)";
                case ("graphics.upscaler", "edge"): return "Edge-aware";
                case ("graphics.upscaler", "fsr"): return "AMD FSR 1";
                case ("graphics.d3d", "dxvk"): return "DXVK";
                case ("net.mode", "none"): return "Blocked";
                case ("net.mode", "loopback"): return "This computer only";
                case ("net.mode", "full"): return "Full access";
            }

            return Value.Length == 0 ? Value : char.ToUpperInvariant(Value[0]) + Value.Substring(1);
        }

        public static bool ChoiceAvailable(string Key, string Value, bool HypervisorAvailable)
        {
            if (Key != BrovanHost.BackendKey)
                return true;

            return Value switch
            {
                "whp" => OperatingSystem.IsWindows() && HypervisorAvailable,
                "kvm" => OperatingSystem.IsLinux() && HypervisorAvailable,
                "fex" => OperatingSystem.IsLinux() && OnArm,
                _ => true,
            };
        }

        public static string CategoryTitle(string Category)
        {
            return Category.ToLowerInvariant() switch
            {
                "backend" => "Emulation",
                "graphics" => "Graphics",
                "platform" => "Memory",
                "network" => "Network",
                "input" => "Input",
                "diagnostics" => "Diagnostics",
                _ => Category.Length == 0 ? "Other" : char.ToUpperInvariant(Category[0]) + Category.Substring(1),
            };
        }

        private static bool Names(List<string> Categories, string Category)
        {
            foreach (string Item in Categories)
            {
                if (string.Equals(Item, Category, StringComparison.OrdinalIgnoreCase))
                    return true;
            }

            return false;
        }

        public static List<CategoryViewModel> BuildCategories(IReadOnlyList<SettingEntry> Schema, SettingsScope Scope, bool IncludeGlobal, MainViewModel Owner)
        {
            List<CategoryViewModel> Result = new List<CategoryViewModel>();
            List<string> Seen = new List<string>();

            foreach (string Category in CategoryOrder)
                Seen.Add(Category);

            foreach (SettingEntry Entry in Schema)
            {
                if (!Names(Seen, Entry.Category))
                    Seen.Add(Entry.Category);
            }

            foreach (string Category in Seen)
            {
                List<SettingRow> Rows = new List<SettingRow>();
                foreach (SettingEntry Entry in Schema)
                {
                    if (!string.Equals(Entry.Category, Category, StringComparison.OrdinalIgnoreCase)
                        || !Entry.AppliesToHost || Array.IndexOf(Hidden, Entry.Key) >= 0)
                        continue;

                    if (Entry.IsGlobal && !IncludeGlobal || Array.IndexOf(Advanced, Entry.Key) >= 0)
                        continue;

                    Rows.Add(SettingRow.Create(Entry, Scope, Owner));
                }

                if (Rows.Count != 0)
                    Result.Add(new CategoryViewModel(CategoryTitle(Category), Rows));
            }

            List<SettingRow> Expert = new List<SettingRow>();
            foreach (string Key in Advanced)
            {
                foreach (SettingEntry Entry in Schema)
                {
                    if (Entry.Key == Key && Entry.AppliesToHost && (!Entry.IsGlobal || IncludeGlobal))
                        Expert.Add(SettingRow.Create(Entry, Scope, Owner));
                }
            }

            if (Expert.Count != 0)
                Result.Add(new CategoryViewModel("Advanced", Expert, true));

            return Result;
        }
    }
}
