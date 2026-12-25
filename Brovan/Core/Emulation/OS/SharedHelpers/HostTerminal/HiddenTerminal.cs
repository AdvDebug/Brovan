using System;
using System.Text;
using System.Threading.Tasks;
using Brovan.Core.Emulation.OS.Windows;

namespace Brovan.Core.Emulation.OS.SharedHelpers
{
    // NT gives a program that starts without a window a console of its own that nobody sees.
    internal sealed class HiddenTerminal : IHostTerminal
    {
        private const int Columns = 120;
        private const int Rows = 30;
        private const int ChunkBytes = 4096;

        private readonly Lazy<Encoding> OutputEncoding;
        private readonly Lazy<TerminalScreen> Screen = new Lazy<TerminalScreen>(static () => new TerminalScreen(Columns, Rows));
        private Decoder Pending;

        // CodePage runs at the first use, because the registry of the guest is not there at its start.
        internal HiddenTerminal(Func<uint> CodePage)
            => OutputEncoding = new Lazy<Encoding>(() => CodePagesEncodingProvider.Instance.GetEncoding((int)CodePage()) ?? new UTF8Encoding(false));

        public HostStreamTarget Stream(HostStreamKind Kind) => HostStreamTarget.Console;

        public Encoding Encoding => OutputEncoding.Value;

        public void Write(ReadOnlySpan<byte> Data, GuestConsoleOutputMode Mode, uint OutputMode)
        {
            // A character of several bytes can come in two writes.
            Pending ??= Encoding.GetDecoder();
            Span<char> Text = stackalloc char[ChunkBytes + 1];
            Span<byte> Utf8 = stackalloc byte[(ChunkBytes + 1) * 3];
            while (!Data.IsEmpty)
            {
                ReadOnlySpan<byte> Chunk = Data.Slice(0, Math.Min(Data.Length, ChunkBytes));
                Data = Data.Slice(Chunk.Length);
                int Characters = Pending.GetChars(Chunk, Text, false);
                Screen.Value.Write(Utf8.Slice(0, Encoding.UTF8.GetBytes(Text.Slice(0, Characters), Utf8)), OutputMode);
            }

            string Replies = Screen.Value.TakeReplies();
            if (Replies != null)
                GeneralHelper.HostConsoleInput.PostText(Replies);
        }

        public TerminalGeometry Geometry => Screen.Value.Geometry;

        public void MoveCursor(int X, int Y) => Screen.Value.MoveCursor(X, Y);

        public int Fill(int X, int Y, char Element, int Count, GuestConsoleOutputMode Mode) => Screen.Value.Fill(X, Y, Element, Count);

        public ushort Attributes
        {
            get => Screen.Value.Attributes;
            set => Screen.Value.Attributes = value;
        }

        public uint CursorSize
        {
            get => Screen.Value.CursorSize;
            set => Screen.Value.CursorSize = value;
        }

        public bool CursorVisible
        {
            get => Screen.Value.CursorVisible;
            set => Screen.Value.CursorVisible = value;
        }

        public bool CursorKeysApplication => Screen.Value.CursorKeysApplication;

        // Nobody types, and a program that reads waits for ever.
        public void StartInput() => GeneralHelper.HostConsoleInput.MarkProducing();

        public void RequestInput(bool Blocking, Task Seen)
        {
        }

        public void SetControlCAsInput(bool Value)
        {
        }

        public void Attach()
        {
        }
    }
}
