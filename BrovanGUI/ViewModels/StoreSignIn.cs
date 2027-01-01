using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using BrovanGUI.Models;

namespace BrovanGUI.ViewModels
{
    public sealed class SteamSignInViewModel : StoreSignInViewModel
    {
        private const int MostSeconds = 30;

        private readonly StoreAccounts Accounts;
        private readonly StoreViewModel Store;
        private int Generation;
        private string Attempt = string.Empty;
        private string CodeKind = string.Empty;
        private string AccountValue = string.Empty;
        private string PasswordValue = string.Empty;
        private string CodeValue = string.Empty;
        private string QrValue = string.Empty;
        private string QrTextValue = string.Empty;
        private string? GuardValue;
        private string? StatusValue;
        private bool BusyValue;
        private bool AsksForQr;

        public SteamSignInViewModel(StoreAccounts Accounts, StoreViewModel Store)
        {
            this.Accounts = Accounts;
            this.Store = Store;
            SignInCommand = new AsyncCommand(SubmitPassword, Fail, () => !Busy);
            CodeCommand = new AsyncCommand(SubmitCode, Fail, () => !Busy);
            NewQrCommand = new AsyncCommand(StartQr, Fail);
        }

        public AsyncCommand SignInCommand { get; }
        public AsyncCommand CodeCommand { get; }
        public AsyncCommand NewQrCommand { get; }
        public RelayCommand CancelCommand => Store.CancelCommand;

        public string Account
        {
            get => AccountValue;
            set => Set(ref AccountValue, value ?? string.Empty);
        }

        public string Password
        {
            get => PasswordValue;
            set => Set(ref PasswordValue, value ?? string.Empty);
        }

        public string Code
        {
            get => CodeValue;
            set => Set(ref CodeValue, value ?? string.Empty);
        }

        public string Qr
        {
            get => QrValue;
            private set => Set(ref QrValue, value);
        }

        public string QrText
        {
            get => QrTextValue;
            private set => Set(ref QrTextValue, value);
        }

        public bool QrEnded => Qr.Length == 0 && Attempt.Length == 0 && !AsksForQr && !Guarded && !Busy;

        public string? Guard
        {
            get => GuardValue;
            private set
            {
                if (!Set(ref GuardValue, value))
                    return;

                Raise(nameof(Guarded));
                Raise(nameof(Choosing));
                Raise(nameof(AsksCode));
            }
        }

        public bool Guarded => Guard != null;
        public bool Choosing => Guard == null;
        public bool AsksCode => Guarded && CodeKind.Length != 0;

        public string? Status
        {
            get => StatusValue;
            private set => Set(ref StatusValue, value);
        }

        public bool Busy
        {
            get => BusyValue;
            private set
            {
                if (!Set(ref BusyValue, value))
                    return;

                SignInCommand.Refresh();
                CodeCommand.Refresh();
                Raise(nameof(QrEnded));
            }
        }

        public override void Start() => _ = StartQr();

        public override void Stop()
        {
            Generation++;
            if (Attempt.Length != 0)
                Cancel(Attempt);
            Attempt = string.Empty;
            CodeKind = string.Empty;
            Password = string.Empty;
            Code = string.Empty;
        }

        private void Cancel(string Which) => _ = Accounts.CallWithoutAccount(Store.Id, "steamSignInCancel", new JsonObject { ["attempt"] = Which });

        private async Task StartQr()
        {
            Stop();
            int Mine = Generation;
            Qr = string.Empty;
            QrText = "Getting a code from Steam\u2026";
            AsksForQr = true;
            Raise(nameof(QrEnded));
            JsonObject Reply = await Accounts.CallWithoutAccount(Store.Id, "steamSignInQr");
            if (Left(Reply, Mine))
                return;

            AsksForQr = false;
            if (!Reply.Ok())
            {
                EndQr(Store.Describe(Reply));
                return;
            }

            Attempt = Reply.Text("attempt");
            Draw(Reply);
            await Poll(Mine, Reply.Number("interval"));
        }

        private void Draw(JsonObject Reply)
        {
            if (Reply.Text("qr") is not { Length: > 0 } Modules || Modules.Length != Reply.Number("qrSize") * Reply.Number("qrSize"))
                return;

            Qr = Modules;
            QrText = "Open Steam on your phone, tap Steam Guard, then scan this code.";
            Raise(nameof(QrEnded));
        }

        private void EndQr(string Why)
        {
            Attempt = string.Empty;
            Qr = string.Empty;
            QrText = Why;
            Raise(nameof(QrEnded));
        }

        // An answer can come after its attempt was left. One that signed in counts, any other attempt is closed at Steam too.
        private bool Left(JsonObject Reply, int Mine)
        {
            if (Mine == Generation)
                return false;

            if (Reply.Ok() && Reply.Text("state") != "done" && Reply.Text("attempt") is { Length: > 0 } Late && Late != Attempt)
                Cancel(Late);
            return true;
        }

        private async Task Poll(int Mine, int Seconds)
        {
            TimeSpan Pause = TimeSpan.FromSeconds(Math.Clamp(Seconds, 1, MostSeconds));
            while (true)
            {
                await Task.Delay(Pause);
                if (Mine != Generation)
                    return;

                JsonObject Reply = await Accounts.Call(Store.Id, "steamSignInPoll", new JsonObject { ["attempt"] = Attempt });
                if (Left(Reply, Mine))
                    return;

                if (Reply.Ok())
                    Draw(Reply);
                else if (Reply.Text("error") != "network")
                {
                    if (Guarded)
                        FailWith(Store.Describe(Reply));
                    else
                        EndQr(Store.Describe(Reply));
                    return;
                }
            }
        }

        private async Task SubmitPassword()
        {
            string Name = Account.Trim();
            if (Name.Length == 0 || Password.Length == 0)
            {
                Status = "Enter your account name and password.";
                return;
            }

            string Secret = Password;
            Stop();
            int Mine = Generation;
            Qr = string.Empty;
            QrText = string.Empty;
            Status = null;
            Busy = true;
            JsonObject Key = await Accounts.CallWithoutAccount(Store.Id, "steamPasswordKey", new JsonObject { ["account"] = Name });
            if (Left(Key, Mine))
                return;
            if (!Key.Ok())
            {
                FailWith(Store.Describe(Key));
                return;
            }

            Attempt = Key.Text("attempt");
            JsonObject Reply = await Accounts.CallWithoutAccount(Store.Id, "steamSignIn", new JsonObject
            {
                ["attempt"] = Attempt,
                ["account"] = Name,
                ["encrypted"] = Encrypt(Secret, Key.Text("modulus"), Key.Text("exponent")),
                ["timestamp"] = Key.Text("timestamp"),
            });
            if (Left(Reply, Mine))
                return;
            if (!Reply.Ok())
            {
                FailWith(Store.Describe(Reply));
                return;
            }

            if (Reply.Text("attempt") is { Length: > 0 } Now)
                Attempt = Now;
            Busy = false;
            ShowGuard(Reply["guards"] as JsonArray);
            await Poll(Mine, Reply.Number("interval"));
        }

        private void ShowGuard(JsonArray? Guards)
        {
            bool Has(string Wanted) => Guards != null && Guards.Any(Guard => Guard is JsonValue Value && Value.TryGetValue(out string? Name) && Name == Wanted);
            CodeKind = Has("emailCode") ? "email" : Has("appCode") ? "app" : string.Empty;
            Guard = CodeKind == "email" ? "Steam sent a code to your email. Enter it here."
                : CodeKind == "app" ? "Enter the code from the Steam app." + (Has("appApproval") ? " You can also approve this sign-in there." : string.Empty)
                : Has("appApproval") ? "Approve this sign-in in the Steam app."
                : Has("emailLink") ? "Steam sent you an email. Open the link in it to approve this sign-in." : "Signing in\u2026";
        }

        private async Task SubmitCode()
        {
            string Typed = Code.Trim();
            if (Typed.Length == 0)
                return;

            int Mine = Generation;
            Status = null;
            Busy = true;
            JsonObject Reply = await Accounts.CallWithoutAccount(Store.Id, "steamSignInCode", new JsonObject { ["attempt"] = Attempt, ["code"] = Typed, ["kind"] = CodeKind });
            if (Mine != Generation)
                return;

            Busy = false;
            if (Reply.Ok())
                Status = "Signing in\u2026";
            else if (Reply.Text("error") == "badCode")
            {
                Code = string.Empty;
                Status = Store.Describe(Reply);
            }
            else
                FailWith(Store.Describe(Reply));
        }

        private void Fail(Exception Error) => FailWith("The sign-in failed. " + Error.Message);

        private void FailWith(string Why)
        {
            Stop();
            Busy = false;
            Guard = null;
            Status = Why;
            _ = StartQr();
        }

        private static string Encrypt(string Secret, string Modulus, string Exponent)
        {
            byte[] Plain = Encoding.UTF8.GetBytes(Secret);
            try
            {
                using RSA Key = RSA.Create(new RSAParameters { Modulus = Bytes(Modulus), Exponent = Bytes(Exponent) });
                return Convert.ToBase64String(Key.Encrypt(Plain, RSAEncryptionPadding.Pkcs1));
            }
            finally
            {
                CryptographicOperations.ZeroMemory(Plain);
            }
        }

        private static byte[] Bytes(string Hex) => Convert.FromHexString(Hex.Length % 2 == 0 ? Hex : "0" + Hex);
    }

    public sealed partial class EpicSignInViewModel : StoreSignInViewModel
    {
        private readonly StoreAccounts Accounts;
        private readonly StoreViewModel Store;
        private string TypedValue = string.Empty;
        private string? StatusValue;
        private string? Tried;
        private bool Busy;

        public EpicSignInViewModel(StoreAccounts Accounts, StoreViewModel Store)
        {
            this.Accounts = Accounts;
            this.Store = Store;
            OpenPageCommand = new AsyncCommand(OpenPage, Error => Status = Error.Message);
        }

        public AsyncCommand OpenPageCommand { get; }
        public RelayCommand CancelCommand => Store.CancelCommand;

        public string Typed
        {
            get => TypedValue;
            set
            {
                if (!Set(ref TypedValue, value ?? string.Empty) || TypedValue.Length == 0)
                    return;

                if (Field().Match(TypedValue) is { Success: true } Whole)
                    _ = Submit(Whole.Groups[1].Value);
                else if (Bare().Match(TypedValue.Trim()) is { Success: true } Only)
                    _ = Submit(Only.Groups[1].Value);
                else
                    Status = "That does not look like Epic's code. Copy the text Epic shows after you sign in.";
            }
        }

        public string? Status
        {
            get => StatusValue;
            private set => Set(ref StatusValue, value);
        }

        public override void Start() => _ = OpenPage();

        private async Task OpenPage()
        {
            Status = null;
            JsonObject Reply = await Accounts.CallWithoutAccount(Store.Id, "signInUrl");
            if (Reply.Text("url") is { Length: > 0 } Address)
                BrovanHost.OpenExternal(Address);
            else
                Status = Store.Describe(Reply);
        }

        // Only Epic's own text counts here. A bare code could be anything that the person copied.
        public void Offer(string Copied)
        {
            if (Field().Match(Copied) is { Success: true } Whole)
                _ = Submit(Whole.Groups[1].Value);
        }

        private async Task Submit(string Found)
        {
            if (Busy || Found == Tried)
                return;

            Tried = Found;
            Busy = true;
            Status = "Signing in\u2026";
            JsonObject Reply = await Accounts.Call(Store.Id, "signIn", new JsonObject { ["code"] = Found.ToLower(CultureInfo.InvariantCulture) });
            Busy = false;
            if (Reply.Ok())
                return;

            if (Reply.Text("error") != "badCode")
                Tried = null;
            Status = Store.Describe(Reply);
        }

        // A browser that shows the answer as a table copies it without the quotes.
        [GeneratedRegex("authorizationCode\"?\\s*:?\\s*\"?([0-9a-fA-F]{32})(?![0-9a-fA-F])")]
        private static partial Regex Field();

        [GeneratedRegex("^\"?([0-9a-fA-F]{32})\"?$")]
        private static partial Regex Bare();
    }
}
