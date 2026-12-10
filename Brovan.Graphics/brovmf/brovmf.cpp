// The hardware MFT decodes in software and uploads NV12 to textures on the client's DXGI device.
#include <initguid.h>
#include <windows.h>
#include <cguid.h>
#include <d3d11.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mferror.h>
#include <mftransform.h>
#include <new>
#include <stdio.h>

// GuestMediaTransforms.H264DecoderClsid registers this class.
DEFINE_GUID(CLSID_BrovanH264DecoderMft, 0x58c48fcc, 0xa7e5, 0x4430, 0xa9, 0x1c, 0x17, 0x47, 0x93, 0xfb, 0x5b, 0x04);
// msmpeg2vdec.dll
DEFINE_GUID(CLSID_MsH264Decoder, 0x62ce7e72, 0x4c71, 0x4d20, 0xb1, 0x5d, 0x45, 0x28, 0x31, 0xa8, 0x7d, 0x9d);

static const wchar_t HardwareUrl[] = L"58C48FCC-A7E5-4430-A91C-174793FB5B04";

static const GUID *const InputSubtypes[] = {&MFVideoFormat_H264, &MFVideoFormat_H264_ES};

static LONG ModuleLocks;
static LONG LiveObjects;

static const DWORD QueuedFrameLimit = 4;
static const DWORD ExtraPoolSamples = 6;
static const DWORD SpareFrameLimit = QueuedFrameLimit + 2;
// 20 ms from now, in 100 ns units.
static const LONGLONG RetryDelay = -200000;

template <class T> static void SafeRelease(T *&Object)
{
    if (Object)
    {
        Object->Release();
        Object = NULL;
    }
}

static bool StatsEnabled()
{
    wchar_t Value[4];
    DWORD Length = GetEnvironmentVariableW(L"BROVAN_MFT_STATS", Value, 4);
    return Length == 1 && Value[0] == L'1';
}

struct MftStats
{
    LONG64 Inputs;
    LONG64 Frames;
    LONG64 Copies;
    LONG64 SystemMemory;
    LONG64 StreamChanges;
    LONG64 PoolWaits;
    LONG64 Flushes;
    LONG64 Drains;
    LONG64 Refusals;
    LONG64 Failures;
    LONG64 Lost;
    HRESULT Refused;
    HRESULT Failed;
};

static void AppendStats(const char *Decoder, const MftStats &Stats)
{
    wchar_t Path[MAX_PATH + 32];
    DWORD Length = GetTempPathW(MAX_PATH, Path);
    if (Length == 0 || Length >= MAX_PATH)
        return;
    lstrcatW(Path, L"brovmf-stats.txt");

    HANDLE File = CreateFileW(Path, FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (File == INVALID_HANDLE_VALUE)
        return;

    char Line[384];
    int Count = snprintf(Line, sizeof(Line),
        "pid=%lu decoder=%s inputs=%lld frames=%lld copies=%lld sysmem=%lld changes=%lld poolwaits=%lld flushes=%lld drains=%lld"
        " refusals=%lld refused=0x%08lX failures=%lld failed=0x%08lX lost=%lld\r\n",
        GetCurrentProcessId(), Decoder, Stats.Inputs, Stats.Frames, Stats.Copies, Stats.SystemMemory, Stats.StreamChanges,
        Stats.PoolWaits, Stats.Flushes, Stats.Drains, Stats.Refusals, (unsigned long)Stats.Refused, Stats.Failures, (unsigned long)Stats.Failed, Stats.Lost);
    if (Count > 0 && Count < (int)sizeof(Line))
    {
        DWORD Written;
        WriteFile(File, Line, (DWORD)Count, &Written, NULL);
    }
    CloseHandle(File);
}

// The MFT lock serializes decoder calls during streaming.
class FrameDecoder
{
public:
    virtual ~FrameDecoder() {}
    virtual const char *Name() const = 0;
    virtual HRESULT Open(IMFMediaType *Input, bool TestOnly) = 0;
    virtual HRESULT GetOutputType(IMFMediaType **Type, DWORD *FrameBytes) = 0;
    virtual HRESULT GetInputInfo(MFT_INPUT_STREAM_INFO *Info) = 0;
    virtual HRESULT Start() = 0;
    // MF_E_NOTACCEPTING while frames wait to be pulled.
    virtual HRESULT Push(IMFSample *Unit) = 0;
    // S_FALSE means no frame is ready. MF_E_END_OF_STREAM marks the end of a drain.
    virtual HRESULT Pull(IMFSample **Frame) = 0;
    // Takes ownership of the source frame after the copy.
    virtual void Recycle(IMFSample *Frame) = 0;
    virtual HRESULT Drain() = 0;
    virtual HRESULT Flush() = 0;
    virtual void Close() = 0;
};

// Windows' H264 decoder in software mode: it never gets a device manager.
class MsH264Decoder final : public FrameDecoder
{
public:
    MsH264Decoder() : Mft(NULL), OutputType(NULL), ProvidesSamples(false), Draining(false), FrameBytes(0), Alignment(0), SpareCount(0) {}

    ~MsH264Decoder() { Close(); }

    HRESULT Create()
    {
        return CoCreateInstance(CLSID_MsH264Decoder, NULL, CLSCTX_INPROC_SERVER, __uuidof(IMFTransform), (void **)&Mft);
    }

    const char *Name() const override { return "msmpeg2vdec"; }

    HRESULT Open(IMFMediaType *Input, bool TestOnly) override
    {
        HRESULT Hr = Mft->SetInputType(0, Input, TestOnly ? MFT_SET_TYPE_TEST_ONLY : 0);
        if (FAILED(Hr) || TestOnly)
            return Hr;
        SafeRelease(OutputType);
        return SelectOutput();
    }

    HRESULT GetOutputType(IMFMediaType **Type, DWORD *Bytes) override
    {
        if (!OutputType)
            return MF_E_TRANSFORM_TYPE_NOT_SET;
        OutputType->AddRef();
        *Type = OutputType;
        *Bytes = FrameBytes;
        return S_OK;
    }

    HRESULT GetInputInfo(MFT_INPUT_STREAM_INFO *Info) override { return Mft->GetInputStreamInfo(0, Info); }

    HRESULT Start() override
    {
        HRESULT Hr = Mft->ProcessMessage(MFT_MESSAGE_NOTIFY_BEGIN_STREAMING, 0);
        return SUCCEEDED(Hr) ? Mft->ProcessMessage(MFT_MESSAGE_NOTIFY_START_OF_STREAM, 0) : Hr;
    }

    HRESULT Push(IMFSample *Unit) override { return Mft->ProcessInput(0, Unit, 0); }

    HRESULT Pull(IMFSample **Frame) override
    {
        *Frame = NULL;
        IMFSample *Sample = NULL;
        HRESULT Hr = ProvidesSamples ? S_OK : TakeSample(&Sample);
        if (FAILED(Hr))
            return Hr;

        MFT_OUTPUT_DATA_BUFFER Data = {};
        Data.pSample = Sample;
        DWORD Status = 0;
        Hr = Mft->ProcessOutput(0, 1, &Data, &Status);
        SafeRelease(Data.pEvents);
        if (Data.pSample != Sample)
            SafeRelease(Sample);

        if (Hr == MF_E_TRANSFORM_NEED_MORE_INPUT || (SUCCEEDED(Hr) && !Data.pSample))
        {
            SafeRelease(Data.pSample);
            if (Hr == MF_E_TRANSFORM_NEED_MORE_INPUT && Draining)
            {
                Draining = false;
                return MF_E_END_OF_STREAM;
            }
            return S_FALSE;
        }
        if (Hr == MF_E_TRANSFORM_STREAM_CHANGE)
        {
            SafeRelease(Data.pSample);
            Hr = SelectOutput();
            return FAILED(Hr) ? Hr : MF_E_TRANSFORM_STREAM_CHANGE;
        }
        if (FAILED(Hr))
        {
            SafeRelease(Data.pSample);
            return Hr;
        }
        *Frame = Data.pSample;
        return S_OK;
    }

    // The decoder fails an output buffer that already holds data.
    void Recycle(IMFSample *Frame) override
    {
        IMFMediaBuffer *Buffer = NULL;
        if (!ProvidesSamples && SpareCount < SpareFrameLimit && SUCCEEDED(Frame->DeleteAllItems())
            && SUCCEEDED(Frame->GetBufferByIndex(0, &Buffer)) && SUCCEEDED(Buffer->SetCurrentLength(0)))
        {
            Buffer->Release();
            Spares[SpareCount++] = Frame;
            return;
        }
        SafeRelease(Buffer);
        Frame->Release();
    }

    HRESULT Drain() override
    {
        HRESULT Hr = Mft->ProcessMessage(MFT_MESSAGE_NOTIFY_END_OF_STREAM, 0);
        if (SUCCEEDED(Hr))
            Hr = Mft->ProcessMessage(MFT_MESSAGE_COMMAND_DRAIN, 0);
        Draining = SUCCEEDED(Hr);
        return Hr;
    }

    HRESULT Flush() override
    {
        Draining = false;
        return Mft->ProcessMessage(MFT_MESSAGE_COMMAND_FLUSH, 0);
    }

    void Close() override
    {
        ReleaseSpares();
        SafeRelease(OutputType);
        if (Mft)
        {
            IMFShutdown *Shutdown = NULL;
            if (SUCCEEDED(Mft->QueryInterface(__uuidof(IMFShutdown), (void **)&Shutdown)))
            {
                Shutdown->Shutdown();
                Shutdown->Release();
            }
            SafeRelease(Mft);
        }
    }

private:
    HRESULT SelectOutput()
    {
        IMFMediaType *Type = NULL;
        HRESULT Hr = S_OK;
        for (DWORD Index = 0;; Index++)
        {
            Hr = Mft->GetOutputAvailableType(0, Index, &Type);
            if (FAILED(Hr))
                return Hr;
            GUID Subtype = GUID_NULL;
            if (SUCCEEDED(Type->GetGUID(MF_MT_SUBTYPE, &Subtype)) && Subtype == MFVideoFormat_NV12)
                break;
            SafeRelease(Type);
        }

        Hr = Mft->SetOutputType(0, Type, 0);
        MFT_OUTPUT_STREAM_INFO Info = {};
        if (SUCCEEDED(Hr))
            Hr = Mft->GetOutputStreamInfo(0, &Info);
        if (FAILED(Hr))
        {
            SafeRelease(Type);
            return Hr;
        }

        SafeRelease(OutputType);
        OutputType = Type;
        ProvidesSamples = (Info.dwFlags & (MFT_OUTPUT_STREAM_PROVIDES_SAMPLES | MFT_OUTPUT_STREAM_CAN_PROVIDE_SAMPLES)) != 0;
        if (Info.cbSize != FrameBytes)
            ReleaseSpares();
        FrameBytes = Info.cbSize;
        Alignment = Info.cbAlignment;
        return S_OK;
    }

    HRESULT TakeSample(IMFSample **Sample)
    {
        if (SpareCount != 0)
        {
            *Sample = Spares[--SpareCount];
            return S_OK;
        }

        IMFMediaBuffer *Buffer = NULL;
        HRESULT Hr = MFCreateSample(Sample);
        if (SUCCEEDED(Hr))
            Hr = Alignment > 1 ? MFCreateAlignedMemoryBuffer(FrameBytes, Alignment - 1, &Buffer) : MFCreateMemoryBuffer(FrameBytes, &Buffer);
        if (SUCCEEDED(Hr))
            Hr = (*Sample)->AddBuffer(Buffer);
        SafeRelease(Buffer);
        if (FAILED(Hr))
            SafeRelease(*Sample);
        return Hr;
    }

    void ReleaseSpares()
    {
        while (SpareCount != 0)
            SafeRelease(Spares[--SpareCount]);
    }

    IMFTransform *Mft;
    IMFMediaType *OutputType;
    bool ProvidesSamples;
    bool Draining;
    DWORD FrameBytes;
    DWORD Alignment;
    IMFSample *Spares[SpareFrameLimit];
    DWORD SpareCount;
};

class H264Mft;

// The allocator can call NotifyRelease under the MFT lock, so defer the wake.
// The waker borrows the MFT pointer and takes its lock before the MFT lock.
class MftWaker final : public IMFVideoSampleAllocatorNotify, public IMFAsyncCallback
{
public:
    explicit MftWaker(H264Mft *Owner) : References(1), Owner(Owner), Timer(NULL)
    {
        InitializeCriticalSection(&Lock);
        InterlockedIncrement(&LiveObjects);
    }

    HRESULT Initialize()
    {
        Timer = CreateThreadpoolTimer(OnTimer, this, NULL);
        return Timer ? S_OK : HRESULT_FROM_WIN32(GetLastError());
    }

    void Arm()
    {
        ULARGE_INTEGER Due;
        Due.QuadPart = (ULONGLONG)RetryDelay;
        FILETIME Time = { Due.LowPart, Due.HighPart };
        SetThreadpoolTimer(Timer, &Time, 0, 0);
    }

    void Detach()
    {
        EnterCriticalSection(&Lock);
        Owner = NULL;
        LeaveCriticalSection(&Lock);
    }

    STDMETHODIMP QueryInterface(REFIID Iid, void **Object) override
    {
        if (!Object)
            return E_POINTER;
        if (Iid == __uuidof(IUnknown) || Iid == __uuidof(IMFVideoSampleAllocatorNotify))
            *Object = static_cast<IMFVideoSampleAllocatorNotify *>(this);
        else if (Iid == __uuidof(IMFAsyncCallback))
            *Object = static_cast<IMFAsyncCallback *>(this);
        else
        {
            *Object = NULL;
            return E_NOINTERFACE;
        }
        AddRef();
        return S_OK;
    }

    STDMETHODIMP_(ULONG) AddRef() override { return (ULONG)InterlockedIncrement(&References); }

    STDMETHODIMP_(ULONG) Release() override
    {
        LONG Count = InterlockedDecrement(&References);
        if (Count == 0)
            delete this;
        return (ULONG)Count;
    }

    STDMETHODIMP NotifyRelease() override
    {
        HRESULT Hr = MFPutWorkItem2(MFASYNC_CALLBACK_QUEUE_MULTITHREADED, 0, static_cast<IMFAsyncCallback *>(this), NULL);
        if (FAILED(Hr))
            Arm();
        return Hr;
    }

    STDMETHODIMP GetParameters(DWORD *, DWORD *) override { return E_NOTIMPL; }

    STDMETHODIMP Invoke(IMFAsyncResult *) override
    {
        Wake();
        return S_OK;
    }

private:
    ~MftWaker()
    {
        if (Timer)
        {
            SetThreadpoolTimer(Timer, NULL, 0, 0);
            WaitForThreadpoolTimerCallbacks(Timer, TRUE);
            CloseThreadpoolTimer(Timer);
        }
        DeleteCriticalSection(&Lock);
        InterlockedDecrement(&LiveObjects);
    }

    static VOID CALLBACK OnTimer(PTP_CALLBACK_INSTANCE, PVOID Context, PTP_TIMER) { static_cast<MftWaker *>(Context)->Wake(); }

    void Wake();

    LONG References;
    CRITICAL_SECTION Lock;
    H264Mft *Owner;
    PTP_TIMER Timer;
};

// A zero Stride marks a decoder type without a usable NV12 layout.
struct FrameLayout
{
    UINT32 Width;
    UINT32 Height;
    LONG Stride;
};

static FrameLayout ReadLayout(IMFMediaType *Type)
{
    FrameLayout Layout = {};
    UINT32 Width = 0, Height = 0;
    LONG Stride = 0;
    if (!Type || FAILED(MFGetAttributeSize(Type, MF_MT_FRAME_SIZE, &Width, &Height)))
        return Layout;
    if (FAILED(Type->GetUINT32(MF_MT_DEFAULT_STRIDE, (UINT32 *)&Stride))
        && FAILED(MFGetStrideForBitmapInfoHeader(MFVideoFormat_NV12.Data1, Width, &Stride)))
        return Layout;
    if (Stride <= 0 || (UINT32)Stride < Width || Height == 0)
        return Layout;
    Layout.Width = Width;
    Layout.Height = Height;
    Layout.Stride = Stride;
    return Layout;
}

struct QueuedItem
{
    QueuedItem *Next;
    IMFSample *Sample;
    bool FormatChange;
    FrameLayout Layout;
};

struct ItemQueue
{
    QueuedItem *Head;
    QueuedItem *Tail;
    DWORD Count;

    void Push(QueuedItem *Item)
    {
        Item->Next = NULL;
        if (Tail)
            Tail->Next = Item;
        else
            Head = Item;
        Tail = Item;
        Count++;
    }

    QueuedItem *Pop()
    {
        QueuedItem *Item = Head;
        if (!Item)
            return NULL;
        Head = Item->Next;
        if (!Head)
            Tail = NULL;
        Count--;
        return Item;
    }

    void Clear()
    {
        while (QueuedItem *Item = Pop())
        {
            SafeRelease(Item->Sample);
            delete Item;
        }
    }
};

class H264Mft final : public IMFTransform, public IMFMediaEventGenerator, public IMFShutdown
{
public:
    H264Mft()
        : References(1), Attributes(NULL), OutputAttributes(NULL), Events(NULL), Decoder(NULL), InputType(NULL), OutputType(NULL),
          DecoderType(NULL), DecoderLayout(), FrameBytes(0), Manager(NULL), DeviceHandle(NULL), Allocator(NULL), Waker(NULL),
          AllocatorReady(false), Streaming(false), Draining(false), DecoderDrained(false), Drained(false), Flushed(false),
          NeedInputPending(false), ShutDown(false), WaitingForType(false), OwedDrain(false), OwedOutputs(0), Failure(S_OK), Stats(),
          RecordStats(StatsEnabled())
    {
        InitializeCriticalSection(&Lock);
        Pending = ItemQueue();
        Ready = ItemQueue();
        InterlockedIncrement(&LiveObjects);
    }

    HRESULT Initialize()
    {
        HRESULT Hr = MFCreateAttributes(&Attributes, 4);
        if (SUCCEEDED(Hr)) Hr = Attributes->SetUINT32(MF_TRANSFORM_ASYNC, TRUE);
        if (SUCCEEDED(Hr)) Hr = Attributes->SetUINT32(MF_SA_D3D11_AWARE, TRUE);
        if (SUCCEEDED(Hr)) Hr = Attributes->SetUINT32(MFT_SUPPORT_DYNAMIC_FORMAT_CHANGE, TRUE);
        if (SUCCEEDED(Hr)) Hr = Attributes->SetString(MFT_ENUM_HARDWARE_URL_Attribute, HardwareUrl);
        if (SUCCEEDED(Hr)) Hr = MFCreateAttributes(&OutputAttributes, 4);
        if (SUCCEEDED(Hr)) Hr = MFCreateEventQueue(&Events);
        if (SUCCEEDED(Hr))
        {
            MsH264Decoder *Software = new (std::nothrow) MsH264Decoder();
            Hr = Software ? Software->Create() : E_OUTOFMEMORY;
            Decoder = Software;
        }
        if (SUCCEEDED(Hr))
        {
            Waker = new (std::nothrow) MftWaker(this);
            Hr = Waker ? Waker->Initialize() : E_OUTOFMEMORY;
        }
        return Hr;
    }

    void OnWake()
    {
        EnterCriticalSection(&Lock);
        if (!ShutDown)
        {
            while (OwedOutputs != 0 && SUCCEEDED(SendEvent(METransformHaveOutput)))
                OwedOutputs--;
            if (OwedDrain && SUCCEEDED(SendEvent(METransformDrainComplete)))
                OwedDrain = false;
            ConvertPending();
            RequestInput();
        }
        LeaveCriticalSection(&Lock);
    }

    STDMETHODIMP QueryInterface(REFIID Iid, void **Object) override
    {
        if (!Object)
            return E_POINTER;
        if (Iid == __uuidof(IUnknown) || Iid == __uuidof(IMFTransform))
            *Object = static_cast<IMFTransform *>(this);
        else if (Iid == __uuidof(IMFMediaEventGenerator))
            *Object = static_cast<IMFMediaEventGenerator *>(this);
        else if (Iid == __uuidof(IMFShutdown))
            *Object = static_cast<IMFShutdown *>(this);
        else
        {
            *Object = NULL;
            return E_NOINTERFACE;
        }
        AddRef();
        return S_OK;
    }

    STDMETHODIMP_(ULONG) AddRef() override { return (ULONG)InterlockedIncrement(&References); }

    STDMETHODIMP_(ULONG) Release() override
    {
        LONG Count = InterlockedDecrement(&References);
        if (Count == 0)
            delete this;
        return (ULONG)Count;
    }

    STDMETHODIMP GetEvent(DWORD Flags, IMFMediaEvent **Event) override
    {
        IMFMediaEventQueue *Queue = TakeEvents();
        if (!Queue)
            return MF_E_SHUTDOWN;
        HRESULT Hr = Queue->GetEvent(Flags, Event);
        Queue->Release();
        return Hr;
    }

    STDMETHODIMP BeginGetEvent(IMFAsyncCallback *Callback, IUnknown *State) override
    {
        IMFMediaEventQueue *Queue = TakeEvents();
        if (!Queue)
            return MF_E_SHUTDOWN;
        HRESULT Hr = Queue->BeginGetEvent(Callback, State);
        Queue->Release();
        return Hr;
    }

    STDMETHODIMP EndGetEvent(IMFAsyncResult *Result, IMFMediaEvent **Event) override
    {
        IMFMediaEventQueue *Queue = TakeEvents();
        if (!Queue)
            return MF_E_SHUTDOWN;
        HRESULT Hr = Queue->EndGetEvent(Result, Event);
        Queue->Release();
        return Hr;
    }

    STDMETHODIMP QueueEvent(MediaEventType Type, REFGUID Extended, HRESULT Status, const PROPVARIANT *Value) override
    {
        IMFMediaEventQueue *Queue = TakeEvents();
        if (!Queue)
            return MF_E_SHUTDOWN;
        HRESULT Hr = Queue->QueueEventParamVar(Type, Extended, Status, Value);
        Queue->Release();
        return Hr;
    }

    STDMETHODIMP Shutdown() override
    {
        EnterCriticalSection(&Lock);
        if (!ShutDown)
        {
            ShutDown = true;
            Events->Shutdown();
            WriteStats();
            ReleaseStreamState();
        }
        LeaveCriticalSection(&Lock);
        return S_OK;
    }

    STDMETHODIMP GetShutdownStatus(MFSHUTDOWN_STATUS *Status) override
    {
        if (!Status)
            return E_POINTER;
        EnterCriticalSection(&Lock);
        bool Done = ShutDown;
        LeaveCriticalSection(&Lock);
        if (!Done)
            return MF_E_INVALIDREQUEST;
        *Status = MFSHUTDOWN_COMPLETED;
        return S_OK;
    }

    STDMETHODIMP GetStreamLimits(DWORD *InputMinimum, DWORD *InputMaximum, DWORD *OutputMinimum, DWORD *OutputMaximum) override
    {
        if (!InputMinimum || !InputMaximum || !OutputMinimum || !OutputMaximum)
            return E_POINTER;
        *InputMinimum = *InputMaximum = *OutputMinimum = *OutputMaximum = 1;
        return S_OK;
    }

    STDMETHODIMP GetStreamCount(DWORD *Inputs, DWORD *Outputs) override
    {
        if (!Inputs || !Outputs)
            return E_POINTER;
        *Inputs = *Outputs = 1;
        return S_OK;
    }

    STDMETHODIMP GetStreamIDs(DWORD, DWORD *, DWORD, DWORD *) override { return E_NOTIMPL; }

    STDMETHODIMP GetInputStreamInfo(DWORD Stream, MFT_INPUT_STREAM_INFO *Info) override
    {
        if (Stream != 0)
            return MF_E_INVALIDSTREAMNUMBER;
        if (!Info)
            return E_POINTER;
        EnterCriticalSection(&Lock);
        HRESULT Hr = ShutDown ? MF_E_SHUTDOWN : Decoder->GetInputInfo(Info);
        LeaveCriticalSection(&Lock);
        return Hr;
    }

    STDMETHODIMP GetOutputStreamInfo(DWORD Stream, MFT_OUTPUT_STREAM_INFO *Info) override
    {
        if (Stream != 0)
            return MF_E_INVALIDSTREAMNUMBER;
        if (!Info)
            return E_POINTER;
        EnterCriticalSection(&Lock);
        HRESULT Hr = S_OK;
        if (ShutDown)
            Hr = MF_E_SHUTDOWN;
        else if (!OutputType)
            Hr = MF_E_TRANSFORM_TYPE_NOT_SET;
        else
        {
            Info->dwFlags = MFT_OUTPUT_STREAM_WHOLE_SAMPLES | MFT_OUTPUT_STREAM_SINGLE_SAMPLE_PER_BUFFER | MFT_OUTPUT_STREAM_FIXED_SAMPLE_SIZE
                | MFT_OUTPUT_STREAM_PROVIDES_SAMPLES;
            Info->cbSize = FrameBytes;
            Info->cbAlignment = 0;
        }
        LeaveCriticalSection(&Lock);
        return Hr;
    }

    STDMETHODIMP GetAttributes(IMFAttributes **Out) override
    {
        if (!Out)
            return E_POINTER;
        *Out = Attributes;
        Attributes->AddRef();
        return S_OK;
    }

    STDMETHODIMP GetInputStreamAttributes(DWORD, IMFAttributes **) override { return E_NOTIMPL; }

    STDMETHODIMP GetOutputStreamAttributes(DWORD Stream, IMFAttributes **Out) override
    {
        if (Stream != 0)
            return MF_E_INVALIDSTREAMNUMBER;
        if (!Out)
            return E_POINTER;
        *Out = OutputAttributes;
        OutputAttributes->AddRef();
        return S_OK;
    }

    STDMETHODIMP DeleteInputStream(DWORD) override { return E_NOTIMPL; }
    STDMETHODIMP AddInputStreams(DWORD, DWORD *) override { return E_NOTIMPL; }

    STDMETHODIMP GetInputAvailableType(DWORD Stream, DWORD Index, IMFMediaType **Type) override
    {
        if (Stream != 0)
            return MF_E_INVALIDSTREAMNUMBER;
        if (!Type)
            return E_POINTER;
        if (Index >= sizeof(InputSubtypes) / sizeof(InputSubtypes[0]))
            return MF_E_NO_MORE_TYPES;
        HRESULT Hr = MFCreateMediaType(Type);
        if (SUCCEEDED(Hr)) Hr = (*Type)->SetGUID(MF_MT_MAJOR_TYPE, MFMediaType_Video);
        if (SUCCEEDED(Hr)) Hr = (*Type)->SetGUID(MF_MT_SUBTYPE, *InputSubtypes[Index]);
        if (FAILED(Hr))
            SafeRelease(*Type);
        return Hr;
    }

    STDMETHODIMP GetOutputAvailableType(DWORD Stream, DWORD Index, IMFMediaType **Type) override
    {
        if (Stream != 0)
            return MF_E_INVALIDSTREAMNUMBER;
        if (!Type)
            return E_POINTER;
        EnterCriticalSection(&Lock);
        HRESULT Hr;
        DWORD Bytes = 0;
        if (ShutDown)
            Hr = MF_E_SHUTDOWN;
        else if (!InputType)
            Hr = MF_E_TRANSFORM_TYPE_NOT_SET;
        else if (Index != 0)
            Hr = MF_E_NO_MORE_TYPES;
        else
            Hr = Decoder->GetOutputType(Type, &Bytes);
        LeaveCriticalSection(&Lock);
        return Hr;
    }

    STDMETHODIMP SetInputType(DWORD Stream, IMFMediaType *Type, DWORD Flags) override
    {
        if (Stream != 0)
            return MF_E_INVALIDSTREAMNUMBER;
        EnterCriticalSection(&Lock);
        HRESULT Hr = S_OK;
        bool TestOnly = (Flags & MFT_SET_TYPE_TEST_ONLY) != 0;
        if (ShutDown)
            Hr = MF_E_SHUTDOWN;
        else if (Pending.Count != 0 || Ready.Count != 0)
            Hr = MF_E_TRANSFORM_CANNOT_CHANGE_MEDIATYPE_WHILE_PROCESSING;
        else if (Type && !IsInputType(Type))
            Hr = MF_E_INVALIDMEDIATYPE;
        else if (Type)
            Hr = Decoder->Open(Type, TestOnly);
        if (SUCCEEDED(Hr) && !TestOnly)
        {
            SafeRelease(InputType);
            SafeRelease(OutputType);
            SetDecoderType(NULL, 0);
            AllocatorReady = false;
            ClearStream();
            if (Type)
            {
                InputType = Type;
                InputType->AddRef();
                IMFMediaType *Decoded = NULL;
                DWORD Bytes = 0;
                Hr = Decoder->GetOutputType(&Decoded, &Bytes);
                if (SUCCEEDED(Hr))
                    SetDecoderType(Decoded, Bytes);
            }
            Drained = false;
            RequestInput();
        }
        LeaveCriticalSection(&Lock);
        return Hr;
    }

    STDMETHODIMP SetOutputType(DWORD Stream, IMFMediaType *Type, DWORD Flags) override
    {
        if (Stream != 0)
            return MF_E_INVALIDSTREAMNUMBER;
        EnterCriticalSection(&Lock);
        HRESULT Hr = S_OK;
        GUID Subtype = GUID_NULL;
        if (ShutDown)
            Hr = MF_E_SHUTDOWN;
        else if (!InputType)
            Hr = MF_E_TRANSFORM_TYPE_NOT_SET;
        else if (Type && (FAILED(Type->GetGUID(MF_MT_SUBTYPE, &Subtype)) || Subtype != MFVideoFormat_NV12 || !SameFrameSize(Type, DecoderType)))
            Hr = MF_E_INVALIDMEDIATYPE;
        else if (!(Flags & MFT_SET_TYPE_TEST_ONLY))
        {
            SafeRelease(OutputType);
            AllocatorReady = false;
            WaitingForType = false;
            if (Type)
            {
                OutputType = Type;
                OutputType->AddRef();
                ConvertPending();
                RequestInput();
            }
        }
        LeaveCriticalSection(&Lock);
        return Hr;
    }

    STDMETHODIMP GetInputCurrentType(DWORD Stream, IMFMediaType **Type) override
    {
        return CurrentType(Stream, &H264Mft::InputType, Type);
    }

    STDMETHODIMP GetOutputCurrentType(DWORD Stream, IMFMediaType **Type) override
    {
        return CurrentType(Stream, &H264Mft::OutputType, Type);
    }

    STDMETHODIMP GetInputStatus(DWORD Stream, DWORD *Status) override
    {
        if (Stream != 0)
            return MF_E_INVALIDSTREAMNUMBER;
        if (!Status)
            return E_POINTER;
        EnterCriticalSection(&Lock);
        *Status = NeedInputPending ? MFT_INPUT_STATUS_ACCEPT_DATA : 0;
        LeaveCriticalSection(&Lock);
        return S_OK;
    }

    STDMETHODIMP GetOutputStatus(DWORD *Status) override
    {
        if (!Status)
            return E_POINTER;
        EnterCriticalSection(&Lock);
        *Status = Ready.Count != 0 ? MFT_OUTPUT_STATUS_SAMPLE_READY : 0;
        LeaveCriticalSection(&Lock);
        return S_OK;
    }

    STDMETHODIMP SetOutputBounds(LONGLONG, LONGLONG) override { return E_NOTIMPL; }
    STDMETHODIMP ProcessEvent(DWORD, IMFMediaEvent *) override { return E_NOTIMPL; }

    STDMETHODIMP ProcessMessage(MFT_MESSAGE_TYPE Message, ULONG_PTR Param) override
    {
        EnterCriticalSection(&Lock);
        HRESULT Hr = S_OK;
        if (ShutDown)
            Hr = MF_E_SHUTDOWN;
        else
        {
            switch (Message)
            {
            case MFT_MESSAGE_SET_D3D_MANAGER:
                Hr = SetManager((IUnknown *)Param);
                break;
            case MFT_MESSAGE_NOTIFY_START_OF_STREAM:
                Hr = Decoder->Start();
                Streaming = true;
                Draining = false;
                Drained = false;
                Flushed = false;
                ConvertPending();
                RequestInput();
                break;
            case MFT_MESSAGE_NOTIFY_END_OF_STREAM:
                Streaming = false;
                NeedInputPending = false;
                break;
            case MFT_MESSAGE_NOTIFY_END_STREAMING:
                Streaming = false;
                break;
            case MFT_MESSAGE_COMMAND_FLUSH:
                Hr = Flush();
                break;
            case MFT_MESSAGE_COMMAND_DRAIN:
                Hr = Drain();
                break;
            case MFT_MESSAGE_COMMAND_MARKER:
                Hr = SendMarker(Param);
                break;
            default:
                break;
            }
        }
        LeaveCriticalSection(&Lock);
        return Hr;
    }

    STDMETHODIMP ProcessInput(DWORD Stream, IMFSample *Sample, DWORD Flags) override
    {
        if (Stream != 0)
            return MF_E_INVALIDSTREAMNUMBER;
        if (!Sample)
            return E_POINTER;
        if (Flags != 0)
            return E_INVALIDARG;
        EnterCriticalSection(&Lock);
        HRESULT Hr = S_OK;
        if (ShutDown)
            Hr = MF_E_SHUTDOWN;
        else if (!IsUnlocked())
            Hr = MF_E_TRANSFORM_ASYNC_LOCKED;
        else if (!NeedInputPending)
            Hr = MF_E_NOTACCEPTING;
        else
        {
            NeedInputPending = false;
            Hr = Decoder->Push(Sample);
            if (Hr == MF_E_NOTACCEPTING)
            {
                Hr = PullFrames();
                if (SUCCEEDED(Hr))
                    Hr = Decoder->Push(Sample);
            }
            if (SUCCEEDED(Hr))
            {
                Stats.Inputs++;
                Hr = PullFrames();
            }
            if (FAILED(Hr))
                Fail(Hr);
            ConvertPending();
            RequestInput();
        }
        LeaveCriticalSection(&Lock);
        return Hr;
    }

    STDMETHODIMP ProcessOutput(DWORD Flags, DWORD Count, MFT_OUTPUT_DATA_BUFFER *Buffers, DWORD *Status) override
    {
        if (Count != 1 || !Buffers || !Status)
            return E_INVALIDARG;
        if (Flags != 0)
            return E_INVALIDARG;
        EnterCriticalSection(&Lock);
        HRESULT Hr = S_OK;
        *Status = 0;
        Buffers[0].dwStatus = 0;
        Buffers[0].pEvents = NULL;
        if (ShutDown)
            Hr = MF_E_SHUTDOWN;
        else if (!IsUnlocked())
            Hr = MF_E_TRANSFORM_ASYNC_LOCKED;
        else if (Buffers[0].dwStreamID != 0)
            Hr = MF_E_INVALIDSTREAMNUMBER;
        else if (Buffers[0].pSample)
            Hr = E_INVALIDARG;
        else if (FAILED(Failure) && !Ready.Head)
            Hr = Failure;
        else if (QueuedItem *Item = Ready.Pop())
        {
            if (Item->FormatChange)
            {
                Buffers[0].dwStatus = MFT_OUTPUT_DATA_BUFFER_FORMAT_CHANGE;
                SafeRelease(OutputType);
                AllocatorReady = false;
                WaitingForType = true;
                Hr = MF_E_TRANSFORM_STREAM_CHANGE;
            }
            else
                Buffers[0].pSample = Item->Sample;
            delete Item;
            ConvertPending();
            FinishDrainIfDone();
            RequestInput();
        }
        else
            Hr = MF_E_TRANSFORM_NEED_MORE_INPUT;
        LeaveCriticalSection(&Lock);
        return Hr;
    }

private:
    ~H264Mft()
    {
        if (Waker)
        {
            Waker->Detach();
            SafeRelease(Waker);
        }
        WriteStats();
        ReleaseStreamState();
        if (Events)
            Events->Shutdown();
        SafeRelease(Events);
        SafeRelease(Attributes);
        SafeRelease(OutputAttributes);
        DeleteCriticalSection(&Lock);
        InterlockedDecrement(&LiveObjects);
    }

    IMFMediaEventQueue *TakeEvents()
    {
        EnterCriticalSection(&Lock);
        IMFMediaEventQueue *Queue = ShutDown ? NULL : Events;
        if (Queue)
            Queue->AddRef();
        LeaveCriticalSection(&Lock);
        return Queue;
    }

    void WriteStats()
    {
        if (RecordStats && Decoder)
            AppendStats(Decoder->Name(), Stats);
        RecordStats = false;
    }

    void ReleaseStreamState()
    {
        Pending.Clear();
        Ready.Clear();
        ReleaseAllocator();
        CloseDevice();
        SafeRelease(Manager);
        SafeRelease(InputType);
        SafeRelease(OutputType);
        SafeRelease(DecoderType);
        if (Decoder)
        {
            Decoder->Close();
            delete Decoder;
            Decoder = NULL;
        }
    }

    HRESULT CurrentType(DWORD Stream, IMFMediaType *H264Mft::*Which, IMFMediaType **Type)
    {
        if (Stream != 0)
            return MF_E_INVALIDSTREAMNUMBER;
        if (!Type)
            return E_POINTER;
        EnterCriticalSection(&Lock);
        IMFMediaType *Current = this->*Which;
        HRESULT Hr = S_OK;
        if (ShutDown)
            Hr = MF_E_SHUTDOWN;
        else if (!Current)
            Hr = MF_E_TRANSFORM_TYPE_NOT_SET;
        else
        {
            Current->AddRef();
            *Type = Current;
        }
        LeaveCriticalSection(&Lock);
        return Hr;
    }

    bool IsUnlocked()
    {
        UINT32 Unlocked = FALSE;
        return SUCCEEDED(Attributes->GetUINT32(MF_TRANSFORM_ASYNC_UNLOCK, &Unlocked)) && Unlocked;
    }

    static bool IsInputType(IMFMediaType *Type)
    {
        GUID Major = GUID_NULL, Subtype = GUID_NULL;
        if (FAILED(Type->GetGUID(MF_MT_MAJOR_TYPE, &Major)) || Major != MFMediaType_Video || FAILED(Type->GetGUID(MF_MT_SUBTYPE, &Subtype)))
            return false;
        for (const GUID *Known : InputSubtypes)
        {
            if (Subtype == *Known)
                return true;
        }
        return false;
    }

    static bool SameFrameSize(IMFMediaType *Type, IMFMediaType *Decoded)
    {
        UINT32 Width = 0, Height = 0, DecodedWidth = 0, DecodedHeight = 0;
        return Decoded && SUCCEEDED(MFGetAttributeSize(Type, MF_MT_FRAME_SIZE, &Width, &Height))
            && SUCCEEDED(MFGetAttributeSize(Decoded, MF_MT_FRAME_SIZE, &DecodedWidth, &DecodedHeight)) && Width == DecodedWidth
            && Height == DecodedHeight;
    }

    HRESULT SetManager(IUnknown *Unknown)
    {
        ClearStream();
        ReleaseAllocator();
        CloseDevice();
        SafeRelease(Manager);
        if (!Unknown)
            return S_OK;
        HRESULT Hr = Unknown->QueryInterface(__uuidof(IMFDXGIDeviceManager), (void **)&Manager);
        if (SUCCEEDED(Hr))
            Hr = CheckOutputTextures();
        if (FAILED(Hr))
        {
            CloseDevice();
            SafeRelease(Manager);
            Stats.Refusals++;
            Stats.Refused = Hr;
        }
        return Hr;
    }

    // Zero bind flags are the sample allocator's last fallback.
    // If the MFT refuses the device manager, mfreadwrite uses system memory samples.
    HRESULT CheckOutputTextures()
    {
        ID3D11Device *Device = NULL;
        HRESULT Hr = LockDevice(&Device);
        if (FAILED(Hr))
            return Hr;
        D3D11_TEXTURE2D_DESC Desc = {};
        Desc.Width = 64;
        Desc.Height = 64;
        Desc.MipLevels = 1;
        Desc.ArraySize = 1;
        Desc.Format = DXGI_FORMAT_NV12;
        Desc.SampleDesc.Count = 1;
        Desc.Usage = D3D11_USAGE_DEFAULT;
        ID3D11Texture2D *Texture = NULL;
        if (FAILED(Device->CreateTexture2D(&Desc, NULL, &Texture)))
            Hr = MF_E_UNSUPPORTED_D3D_TYPE;
        SafeRelease(Texture);
        Manager->UnlockDevice(DeviceHandle, FALSE);
        SafeRelease(Device);
        return Hr;
    }

    void ClearStream()
    {
        Pending.Clear();
        Ready.Clear();
        OwedOutputs = 0;
        OwedDrain = false;
        Failure = S_OK;
    }

    void CloseDevice()
    {
        if (Manager && DeviceHandle)
            Manager->CloseDeviceHandle(DeviceHandle);
        DeviceHandle = NULL;
    }

    HRESULT SetPoolCallback(IMFVideoSampleAllocatorNotify *Notify)
    {
        IMFVideoSampleAllocatorCallback *Callback = NULL;
        HRESULT Hr = Allocator->QueryInterface(__uuidof(IMFVideoSampleAllocatorCallback), (void **)&Callback);
        if (SUCCEEDED(Hr))
        {
            Hr = Callback->SetCallback(Notify);
            Callback->Release();
        }
        return Hr;
    }

    void ReleaseAllocator()
    {
        if (Allocator)
        {
            SetPoolCallback(NULL);
            Allocator->UninitializeSampleAllocator();
            SafeRelease(Allocator);
        }
        AllocatorReady = false;
    }

    HRESULT PrepareAllocator()
    {
        if (AllocatorReady)
            return S_OK;
        if (!Allocator)
        {
            HRESULT Hr = MFCreateVideoSampleAllocatorEx(__uuidof(IMFVideoSampleAllocatorEx), (void **)&Allocator);
            if (SUCCEEDED(Hr))
                Hr = Allocator->SetDirectXManager(Manager);
            if (SUCCEEDED(Hr))
                Hr = SetPoolCallback(Waker);
            if (FAILED(Hr))
            {
                SafeRelease(Allocator);
                return Hr;
            }
        }
        else
            Allocator->UninitializeSampleAllocator();

        UINT32 Minimum = 0;
        OutputAttributes->GetUINT32(MF_SA_MINIMUM_OUTPUT_SAMPLE_COUNT, &Minimum);
        if (Minimum > 32)
            Minimum = 32;
        DWORD Initial = Minimum + QueuedFrameLimit;
        HRESULT Hr = Allocator->InitializeSampleAllocatorEx(Initial, Initial + ExtraPoolSamples, OutputAttributes, OutputType);
        if (SUCCEEDED(Hr))
            AllocatorReady = true;
        return Hr;
    }

    HRESULT LockDevice(ID3D11Device **Device)
    {
        if (!DeviceHandle)
        {
            HRESULT Hr = Manager->OpenDeviceHandle(&DeviceHandle);
            if (FAILED(Hr))
                return Hr;
        }
        HRESULT Hr = Manager->LockDevice(DeviceHandle, __uuidof(ID3D11Device), (void **)Device, TRUE);
        if (Hr == MF_E_DXGI_NEW_VIDEO_DEVICE)
        {
            CloseDevice();
            ReleaseAllocator();
        }
        return Hr;
    }

    HRESULT CopyFrame(const QueuedItem *Item, IMFSample **Out)
    {
        const FrameLayout &Layout = Item->Layout;
        IMFSample *Frame = Item->Sample;
        if (Layout.Stride == 0)
            return MF_E_INVALIDMEDIATYPE;
        HRESULT Hr = PrepareAllocator();
        if (FAILED(Hr))
            return Hr;
        IMFSample *Target = NULL;
        Hr = Allocator->AllocateSample(&Target);
        if (FAILED(Hr))
            return Hr;

        IMFMediaBuffer *Source = NULL;
        IMFMediaBuffer *TargetBuffer = NULL;
        IMFDXGIBuffer *Dxgi = NULL;
        ID3D11Texture2D *Texture = NULL;
        ID3D11Device *Device = NULL;
        BYTE *Data = NULL;
        DWORD Length = 0;
        UINT Subresource = 0;
        Hr = Frame->ConvertToContiguousBuffer(&Source);
        if (SUCCEEDED(Hr)) Hr = Target->GetBufferByIndex(0, &TargetBuffer);
        if (SUCCEEDED(Hr)) Hr = TargetBuffer->QueryInterface(__uuidof(IMFDXGIBuffer), (void **)&Dxgi);
        if (SUCCEEDED(Hr)) Hr = Dxgi->GetResource(__uuidof(ID3D11Texture2D), (void **)&Texture);
        if (SUCCEEDED(Hr)) Hr = Dxgi->GetSubresourceIndex(&Subresource);
        if (SUCCEEDED(Hr))
        {
            // UpdateSubresource reads a whole subresource of the texture's size from Data.
            D3D11_TEXTURE2D_DESC Desc = {};
            Texture->GetDesc(&Desc);
            if (Desc.Format != DXGI_FORMAT_NV12 || Desc.Width != Layout.Width || Desc.Height != Layout.Height)
                Hr = MF_E_INVALIDMEDIATYPE;
        }
        if (SUCCEEDED(Hr)) Hr = Source->Lock(&Data, NULL, &Length);
        if (SUCCEEDED(Hr))
        {
            UINT64 Needed = (UINT64)Layout.Stride * Layout.Height + (UINT64)Layout.Stride * ((Layout.Height + 1) / 2);
            if (Needed > Length)
                Hr = MF_E_BUFFERTOOSMALL;
            if (SUCCEEDED(Hr))
                Hr = LockDevice(&Device);
            if (SUCCEEDED(Hr))
            {
                ID3D11DeviceContext *Context = NULL;
                Device->GetImmediateContext(&Context);
                Context->UpdateSubresource(Texture, Subresource, NULL, Data, (UINT)Layout.Stride, 0);
                Context->Release();
                Manager->UnlockDevice(DeviceHandle, FALSE);
                SafeRelease(Device);
            }
            Source->Unlock();
        }
        if (SUCCEEDED(Hr))
            Hr = TargetBuffer->SetCurrentLength(TargetBuffer->GetMaxLength(&Length) == S_OK ? Length : 0);
        if (SUCCEEDED(Hr))
            Hr = CopySampleData(Frame, Target);

        SafeRelease(Texture);
        SafeRelease(Dxgi);
        SafeRelease(TargetBuffer);
        SafeRelease(Source);
        if (FAILED(Hr))
        {
            SafeRelease(Target);
            return Hr;
        }
        Stats.Copies++;
        *Out = Target;
        return S_OK;
    }

    static HRESULT CopySampleData(IMFSample *From, IMFSample *To)
    {
        LONGLONG Value = 0;
        if (SUCCEEDED(From->GetSampleTime(&Value)))
            To->SetSampleTime(Value);
        if (SUCCEEDED(From->GetSampleDuration(&Value)))
            To->SetSampleDuration(Value);

        UINT32 Count = 0;
        HRESULT Hr = From->GetCount(&Count);
        for (UINT32 Index = 0; SUCCEEDED(Hr) && Index < Count; Index++)
        {
            GUID Key;
            PROPVARIANT Item;
            PropVariantInit(&Item);
            Hr = From->GetItemByIndex(Index, &Key, &Item);
            if (SUCCEEDED(Hr))
                Hr = To->SetItem(Key, Item);
            PropVariantClear(&Item);
        }
        return Hr;
    }

    HRESULT PullFrames()
    {
        for (;;)
        {
            IMFSample *Frame = NULL;
            HRESULT Hr = Decoder->Pull(&Frame);
            if (Hr == S_FALSE)
                return S_OK;
            if (Hr == MF_E_END_OF_STREAM)
            {
                DecoderDrained = true;
                return S_OK;
            }
            if (Hr == MF_E_TRANSFORM_STREAM_CHANGE)
            {
                Hr = TakeDecoderType();
                if (FAILED(Hr))
                    return Hr;
                continue;
            }
            if (FAILED(Hr))
                return Hr;

            QueuedItem *Item = new (std::nothrow) QueuedItem();
            if (!Item)
            {
                Frame->Release();
                return E_OUTOFMEMORY;
            }
            Item->Sample = Frame;
            Item->FormatChange = false;
            // Frames pulled before a stream change wait in Pending with the old layout.
            Item->Layout = DecoderLayout;
            Pending.Push(Item);
            Stats.Frames++;
        }
    }

    HRESULT TakeDecoderType()
    {
        IMFMediaType *Type = NULL;
        DWORD Bytes = 0;
        HRESULT Hr = Decoder->GetOutputType(&Type, &Bytes);
        if (FAILED(Hr))
            return Hr;

        DWORD Equal = 0;
        bool Same = DecoderType && DecoderType->IsEqual(Type, &Equal) == S_OK;
        SetDecoderType(Type, Bytes);
        return Same ? S_OK : QueueFormatChange();
    }

    void SetDecoderType(IMFMediaType *Type, DWORD Bytes)
    {
        SafeRelease(DecoderType);
        DecoderType = Type;
        DecoderLayout = ReadLayout(Type);
        FrameBytes = Bytes;
    }

    HRESULT QueueFormatChange()
    {
        QueuedItem *Item = new (std::nothrow) QueuedItem();
        if (!Item)
            return E_OUTOFMEMORY;
        Item->Sample = NULL;
        Item->FormatChange = true;
        Pending.Push(Item);
        Stats.StreamChanges++;
        return S_OK;
    }

    void ConvertPending()
    {
        while (!WaitingForType && !Flushed && SUCCEEDED(Failure) && Pending.Head)
        {
            QueuedItem *Item = Pending.Head;
            if (Item->FormatChange)
            {
                Pending.Pop();
                Ready.Push(Item);
                WaitingForType = true;
                PostOutput();
                return;
            }
            if (!OutputType)
                return;

            if (Manager)
            {
                IMFSample *Out = NULL;
                HRESULT Hr = CopyFrame(Item, &Out);
                if (Hr == MF_E_DXGI_NEW_VIDEO_DEVICE)
                    Hr = CopyFrame(Item, &Out);
                if (Hr == MF_E_SAMPLEALLOCATOR_EMPTY)
                {
                    Stats.PoolWaits++;
                    return;
                }
                if (FAILED(Hr))
                {
                    Fail(Hr);
                    return;
                }
                Decoder->Recycle(Item->Sample);
                Item->Sample = Out;
            }
            else
                Stats.SystemMemory++;

            Pending.Pop();
            Ready.Push(Item);
            PostOutput();
        }
    }

    void RequestInput()
    {
        if (!Streaming || Draining || Drained || Flushed || NeedInputPending || WaitingForType || !InputType || FAILED(Failure))
            return;
        if (Pending.Count + Ready.Count >= QueuedFrameLimit)
            return;
        if (SUCCEEDED(SendEvent(METransformNeedInput)))
            NeedInputPending = true;
    }

    // mfreadwrite drops events queued before its flush marker and then sends MFT_MESSAGE_NOTIFY_START_OF_STREAM.
    HRESULT Flush()
    {
        Stats.Flushes++;
        HRESULT Hr = Decoder->Flush();
        ClearStream();
        Draining = false;
        DecoderDrained = false;
        Drained = false;
        NeedInputPending = false;
        Flushed = true;
        WaitingForType = !OutputType;
        if (OutputType && DecoderType && !SameFrameSize(OutputType, DecoderType))
            QueueFormatChange();
        return Hr;
    }

    HRESULT Drain()
    {
        Stats.Drains++;
        Draining = true;
        DecoderDrained = false;
        NeedInputPending = false;
        HRESULT Hr = Decoder->Drain();
        if (SUCCEEDED(Hr))
            Hr = PullFrames();
        if (FAILED(Hr))
            Fail(Hr);
        ConvertPending();
        FinishDrainIfDone();
        return Hr;
    }

    void FinishDrainIfDone()
    {
        if (!Draining || !DecoderDrained || Pending.Count != 0 || Ready.Count != 0)
            return;
        Draining = false;
        DecoderDrained = false;
        Drained = true;
        if (FAILED(SendEvent(METransformDrainComplete)))
            OwedDrain = true;
    }

    HRESULT SendMarker(ULONG_PTR Context)
    {
        IMFMediaEvent *Event = NULL;
        HRESULT Hr = MFCreateMediaEvent(METransformMarker, GUID_NULL, S_OK, NULL, &Event);
        if (SUCCEEDED(Hr))
            Hr = Event->SetUINT64(MF_EVENT_MFT_CONTEXT, (UINT64)Context);
        if (SUCCEEDED(Hr))
            Hr = Events->QueueEvent(Event);
        SafeRelease(Event);
        return Hr;
    }

    // A dropped event can stall the source reader, so retry from the timer.
    HRESULT SendEvent(MediaEventType Type)
    {
        IMFMediaEvent *Event = NULL;
        HRESULT Hr = MFCreateMediaEvent(Type, GUID_NULL, S_OK, NULL, &Event);
        if (SUCCEEDED(Hr) && (Type == METransformNeedInput || Type == METransformDrainComplete))
            Hr = Event->SetUINT32(MF_EVENT_MFT_INPUT_STREAM_ID, 0);
        if (SUCCEEDED(Hr))
            Hr = Events->QueueEvent(Event);
        SafeRelease(Event);
        if (FAILED(Hr) && !ShutDown)
        {
            Stats.Lost++;
            Waker->Arm();
        }
        return Hr;
    }

    void PostOutput()
    {
        if (FAILED(SendEvent(METransformHaveOutput)))
            OwedOutputs++;
    }

    // mfreadwrite takes an MEError from the MFT as non-fatal, and fails the read only when ProcessOutput fails.
    void Fail(HRESULT Status)
    {
        if (FAILED(Failure))
            return;
        Stats.Failures++;
        Stats.Failed = Status;
        Failure = Status;
        Events->QueueEventParamVar(MEError, GUID_NULL, Status, NULL);
        PostOutput();
    }

    LONG References;
    CRITICAL_SECTION Lock;
    IMFAttributes *Attributes;
    IMFAttributes *OutputAttributes;
    IMFMediaEventQueue *Events;
    FrameDecoder *Decoder;
    IMFMediaType *InputType;
    IMFMediaType *OutputType;
    IMFMediaType *DecoderType;
    FrameLayout DecoderLayout;
    DWORD FrameBytes;
    IMFDXGIDeviceManager *Manager;
    HANDLE DeviceHandle;
    IMFVideoSampleAllocatorEx *Allocator;
    MftWaker *Waker;
    ItemQueue Pending;
    ItemQueue Ready;
    bool AllocatorReady;
    bool Streaming;
    bool Draining;
    bool DecoderDrained;
    bool Drained;
    bool Flushed;
    bool NeedInputPending;
    bool ShutDown;
    bool WaitingForType;
    bool OwedDrain;
    DWORD OwedOutputs;
    HRESULT Failure;
    MftStats Stats;
    bool RecordStats;
};

void MftWaker::Wake()
{
    EnterCriticalSection(&Lock);
    if (Owner)
        Owner->OnWake();
    LeaveCriticalSection(&Lock);
}

class ClassFactory final : public IClassFactory
{
public:
    STDMETHODIMP QueryInterface(REFIID Iid, void **Object) override
    {
        if (!Object)
            return E_POINTER;
        if (Iid == __uuidof(IUnknown) || Iid == __uuidof(IClassFactory))
        {
            *Object = static_cast<IClassFactory *>(this);
            AddRef();
            return S_OK;
        }
        *Object = NULL;
        return E_NOINTERFACE;
    }

    STDMETHODIMP_(ULONG) AddRef() override { return (ULONG)InterlockedIncrement(&LiveObjects); }
    STDMETHODIMP_(ULONG) Release() override { return (ULONG)InterlockedDecrement(&LiveObjects); }

    STDMETHODIMP CreateInstance(IUnknown *Outer, REFIID Iid, void **Object) override
    {
        if (!Object)
            return E_POINTER;
        *Object = NULL;
        if (Outer)
            return CLASS_E_NOAGGREGATION;
        H264Mft *Mft = new (std::nothrow) H264Mft();
        if (!Mft)
            return E_OUTOFMEMORY;
        HRESULT Hr = Mft->Initialize();
        if (SUCCEEDED(Hr))
            Hr = Mft->QueryInterface(Iid, Object);
        Mft->Release();
        return Hr;
    }

    STDMETHODIMP LockServer(BOOL Lock) override
    {
        if (Lock)
            InterlockedIncrement(&ModuleLocks);
        else
            InterlockedDecrement(&ModuleLocks);
        return S_OK;
    }
};

static ClassFactory Factory;

extern "C" HRESULT STDAPICALLTYPE DllGetClassObject(REFCLSID Clsid, REFIID Iid, void **Object)
{
    if (!Object)
        return E_POINTER;
    *Object = NULL;
    if (Clsid != CLSID_BrovanH264DecoderMft)
        return CLASS_E_CLASSNOTAVAILABLE;
    return Factory.QueryInterface(Iid, Object);
}

extern "C" HRESULT STDAPICALLTYPE DllCanUnloadNow()
{
    return ModuleLocks == 0 && LiveObjects == 0 ? S_OK : S_FALSE;
}

BOOL WINAPI DllMain(HINSTANCE Instance, DWORD Reason, LPVOID)
{
    if (Reason == DLL_PROCESS_ATTACH)
        DisableThreadLibraryCalls(Instance);
    return TRUE;
}
