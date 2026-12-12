/*
 * AegisDriverProtocol.h - the contract between AegisMon (driver) and AegisAgent (app).
 *
 * Events are a tagged, variable-length stream: a fixed AEGIS_EVENT_HEADER
 * followed by a type-specific payload. The driver packs whole events back to
 * back; the agent walks them using header->Size and dispatches on header->Type.
 * Adding a new event source = a new Type + payload struct here; the transport
 * (queue + IOCTL) never changes.
 *
 * Safe to include from kernel mode (after <ntddk.h> or <fltKernel.h>) and user
 * mode (after <windows.h> + <winioctl.h>): both supply CTL_CODE, LARGE_INTEGER,
 * and the integer/wchar_t types used below.
 */
#pragma once

/* Bumped whenever a payload's layout changes, not just when a type is added.
 * The agent refuses a driver it does not understand rather than misreading
 * fields, which is the failure mode a silent layout change produces.
 *   1 - process, thread, image events (bare ProcessId)
 *   2 - process events carry AEGIS_PROCESS_KEY; file events added
 *   3 - network connection events added
 *   4 - events move through a shared ring instead of a copied batch */
#define AEGIS_PROTOCOL_VERSION 4

/* One device, three names:
 *   AEGIS_DEVICE_NAME   the kernel-internal object the driver creates
 *   AEGIS_SYMLINK_NAME  an object-manager symlink pointing at it
 *   AEGIS_USERMODE_PATH what user mode's CreateFile() opens, which Win32
 *                       resolves through the \??\ symlink above. */
#define AEGIS_DEVICE_NAME    L"\\Device\\AegisMon"
#define AEGIS_SYMLINK_NAME   L"\\??\\AegisMon"
#define AEGIS_USERMODE_PATH  "\\\\.\\AegisMon"

/* Map the event ring into the caller's address space; returns AEGIS_RING_INFO.
 * One mapping at a time, released when the handle is closed.
 * Device type FILE_DEVICE_UNKNOWN (not a literal 0x8000, which would shift into
 * the sign bit and make the control code a negative int). 0x800-0xFFF is the
 * vendor-defined function range. */
#define IOCTL_AEGIS_MAP_RING \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x802, METHOD_BUFFERED, FILE_READ_DATA)

/* Block until the ring has something to read. Completes immediately if it
 * already does, so a caller that drains first never misses a wakeup. */
#define IOCTL_AEGIS_WAIT_EVENTS \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x803, METHOD_BUFFERED, FILE_READ_DATA)

/* Report the driver's protocol version so the agent can refuse a mismatch
 * before it starts reinterpreting payload bytes. Returns AEGIS_VERSION_INFO. */
#define IOCTL_AEGIS_GET_VERSION \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801, METHOD_BUFFERED, FILE_READ_DATA)

/* Max characters (WCHARs) of an image/file path we record, including NUL room. */
#define AEGIS_MAX_PATH 512

typedef enum _AEGIS_EVENT_TYPE {
    AegisEvtProcessCreate = 1,
    AegisEvtProcessExit   = 2,
    AegisEvtThreadCreate  = 3,
    AegisEvtThreadExit    = 4,
    AegisEvtImageLoad     = 5,
    AegisEvtFileOp        = 6,
    AegisEvtNetConn       = 7,   /* see AEGIS_NET_EVENT                    */
    AegisEvtDropped       = 8,   /* retired: drops are counted in the ring  */
    AegisEvtPadding       = 9,   /* filler to the end of the ring; skip it  */
} AEGIS_EVENT_TYPE;

#pragma pack(push, 8)

/*
 * The shared event ring.
 *
 * The driver allocates one region of non-paged memory and maps it into the
 * agent, which reads events out of it directly: this header sits at the base of
 * the mapping, the records follow at HeaderSize.
 *
 * Producer and Consumer are byte counts that only ever increase, so the
 * distance between them is how much is outstanding and neither wraps at an
 * awkward moment; the position in the data area is the counter masked to
 * DataSize, which is why DataSize is a power of two.
 *
 * A record is committed by writing its Size last. The reader must therefore
 * treat Size 0 as "reserved but not finished yet" and stop, and must never read
 * past Producer, where the bytes belong to nobody.
 *
 * Drops are counted here rather than reported as an event, because the moment
 * there is no room for an event is exactly the moment there is no room for a
 * record saying so.
 */
#define AEGIS_RING_MAGIC 0x47495241u   /* 'ARIG' */

typedef struct _AEGIS_RING_HEADER {
    unsigned long Magic;
    unsigned long HeaderSize;     /* base to the first record            */
    unsigned long DataSize;       /* power of two                        */
    unsigned long Reserved;
    volatile unsigned __int64 Producer;   /* bytes reserved, monotonic   */
    volatile unsigned __int64 Consumer;   /* bytes consumed, monotonic   */
    volatile unsigned long    Dropped;        /* events with no room     */
    volatile unsigned long    DroppedFirst;   /* Sequence of the first   */
    volatile unsigned long    DroppedLast;    /* Sequence of the latest  */
    unsigned long             Reserved2;
} AEGIS_RING_HEADER, *PAEGIS_RING_HEADER;

/* Returned by IOCTL_AEGIS_MAP_RING. */
typedef struct _AEGIS_RING_INFO {
    unsigned __int64 Address;    /* user-mode base of the mapping */
    unsigned long    TotalSize;  /* HeaderSize + DataSize          */
    unsigned long    Reserved;
} AEGIS_RING_INFO, *PAEGIS_RING_INFO;

typedef struct _AEGIS_VERSION_INFO {
    unsigned long Protocol;      /* AEGIS_PROTOCOL_VERSION the driver was built with */
    unsigned long LargestEvent;  /* AEGIS_MAX_EVENT_SIZE as the driver computes it */
} AEGIS_VERSION_INFO, *PAEGIS_VERSION_INFO;

/* Prefix on every event in the stream. */
typedef struct _AEGIS_EVENT_HEADER {
    unsigned short Size;        /* total bytes: this header + payload      */
    unsigned short Type;        /* one of AEGIS_EVENT_TYPE                  */
    unsigned long  Sequence;    /* enqueue order; gaps can reveal eviction  */
    LARGE_INTEGER  Timestamp;   /* system time, 100ns units since 1601     */
} AEGIS_EVENT_HEADER, *PAEGIS_EVENT_HEADER;

/*
 * Identifies a process instance, not a PID.
 *
 * Windows recycles PIDs, so a PID alone is ambiguous over a boot: a file write
 * attributed to PID 4812 may belong to a process that has since exited. A
 * server reconstructing a process tree from hours of telemetry would not be
 * missing data, it would be wrong.
 *
 * StartKey comes from PsGetProcessStartKey(), unique for the boot session.
 * ProcessId stays because it is what every other tool prints.
 */
typedef struct _AEGIS_PROCESS_KEY {
    unsigned long    ProcessId;
    unsigned long    Reserved;
    unsigned __int64 StartKey;   /* 0 if unavailable (e.g. no PEPROCESS in hand) */
} AEGIS_PROCESS_KEY, *PAEGIS_PROCESS_KEY;

/* Payload for AegisEvtProcessCreate (full) and AegisEvtProcessExit (Process only). */
typedef struct _AEGIS_PROCESS_EVENT {
    AEGIS_PROCESS_KEY Process;
    unsigned long  ParentProcessId;
    unsigned long  CreatingProcessId; /* process owning the creating thread  */
    unsigned short ImagePathLength;   /* WCHAR count in ImagePath, no NUL     */
    unsigned char  ImagePathExact;    /* exact source name and not truncated   */
    unsigned char  Reserved;
    wchar_t        ImagePath[AEGIS_MAX_PATH];
} AEGIS_PROCESS_EVENT, *PAEGIS_PROCESS_EVENT;

/* Payload for AegisEvtThreadCreate (full) and AegisEvtThreadExit (Ids only).
 * Remote marks a thread whose creator is a different process than the one it
 * runs in - the shape of CreateRemoteThread injection, though a parent starting
 * its child's first thread looks the same, so it's a lead to correlate.
 *
 * These carry bare PIDs, not AEGIS_PROCESS_KEY: the thread-notify callback is
 * handed only a PID, and turning that into a PEPROCESS costs a lookup that
 * cannot run at the IRQL the callback may arrive at. The server resolves them
 * against the process events, which do carry keys. */
typedef struct _AEGIS_THREAD_EVENT {
    unsigned long  ProcessId;
    unsigned long  ThreadId;
    unsigned long  CreatingProcessId;
    unsigned char  Remote;            /* 1 if CreatingProcessId != ProcessId   */
    unsigned char  Reserved[3];
} AEGIS_THREAD_EVENT, *PAEGIS_THREAD_EVENT;

/* Payload for AegisEvtImageLoad: an image (user-mode DLL or kernel driver)
 * mapped into a process. ProcessId is 0 for a kernel driver. */
typedef struct _AEGIS_IMAGE_EVENT {
    unsigned long    ProcessId;
    unsigned char    SystemModeImage; /* 1 if loaded into the kernel, not a process */
    unsigned char    ImagePathExact;  /* exact source name and not truncated   */
    unsigned short   ImagePathLength; /* WCHAR count in ImagePath, no NUL       */
    unsigned __int64 ImageBase;       /* where it mapped                        */
    unsigned __int64 ImageSize;
    wchar_t          ImagePath[AEGIS_MAX_PATH];
} AEGIS_IMAGE_EVENT, *PAEGIS_IMAGE_EVENT;

/* What a file event reports. Plain opens are deliberately absent: they
 * outnumber everything else by orders of magnitude and say almost nothing. */
typedef enum _AEGIS_FILE_ACTION {
    AegisFileCreated     = 1,   /* a create that actually produced a new file */
    AegisFileOverwritten = 2,   /* an existing file truncated or superseded   */
    AegisFileWritten     = 3,   /* first non-paging write on a handle         */
    AegisFileRenamed     = 4,   /* Path -> Target                             */
    AegisFileDeleted     = 5,   /* delete requested via file disposition      */
    AegisFileTruncated   = 6,   /* explicit length change; Length = new size  */
} AEGIS_FILE_ACTION;

/*
 * Payload for AegisEvtFileOp.
 *
 * Offset is signed because Windows uses negative values as sentinels rather
 * than positions: ByteOffset -1 means "at the current file pointer" or "at the
 * end of the file", which is what an append looks like. The agent renders a
 * negative offset as an append rather than as 18446744073709551615.
 *
 * AegisFileTruncated is any explicit set of a file's length, so a caller that
 * grows a file looks like one that empties it; telling them apart needs the old
 * size, which is one more query per event.
 *
 * Path is the normalized name, absolute and canonical. Target is not: it comes
 * out of the caller's FILE_RENAME_INFORMATION buffer as written, so it may be a
 * \??\C:\... form, or a bare leaf when RootDirectory was set (TargetExact is 0
 * then). A server has to canonicalize Target before matching it against a Path.
 *
 * The two inline AEGIS_MAX_PATH arrays make this the widest event by far
 * (~2 KB), and the queue bounds itself by event count, so the worst-case
 * non-paged footprint grows with it - the argument for moving the wire format
 * to variable-length strings described by {offset, length}.
 */
typedef struct _AEGIS_FILE_EVENT {
    AEGIS_PROCESS_KEY Process;        /* the process that asked for the I/O    */
    unsigned long    ThreadId;
    unsigned char    Action;          /* one of AEGIS_FILE_ACTION              */
    unsigned char    PathExact;       /* Path is normalized and not truncated  */
    unsigned char    TargetExact;
    unsigned char    Reserved;
    unsigned short   PathLength;      /* WCHAR count in Path, no NUL           */
    unsigned short   TargetLength;    /* 0 unless Action is AegisFileRenamed   */
    __int64          Offset;          /* AegisFileWritten; negative = append    */
    unsigned __int64 Length;          /* Written: bytes. Truncated: new size.   */
    wchar_t          Path[AEGIS_MAX_PATH];
    wchar_t          Target[AEGIS_MAX_PATH];
} AEGIS_FILE_EVENT, *PAEGIS_FILE_EVENT;

/* Direction of a connection, as the layer that reported it sees it. */
typedef enum _AEGIS_NET_DIRECTION {
    AegisNetOutbound = 1,   /* ALE_AUTH_CONNECT: this machine connecting out  */
    AegisNetInbound  = 2,   /* ALE_AUTH_RECV_ACCEPT: something connecting in  */
} AEGIS_NET_DIRECTION;

/*
 * Payload for AegisEvtNetConn.
 *
 * Addresses are always in network byte order: 4 bytes used when Family is 4,
 * all 16 when it is 6. WFP reports an IPv4 address as a host-order UINT32 and
 * an IPv6 address as a byte array, so the driver converts the former rather
 * than leave the agent to know which layer each event came from.
 *
 * KeyResolved says whether Process.StartKey is real. The classify callback is
 * handed a PID and nothing else, so the key comes from the driver's own
 * PID -> start key table; a process that started before the driver loaded and
 * has not been resolved since reports KeyResolved 0 and StartKey 0.
 */
typedef struct _AEGIS_NET_EVENT {
    AEGIS_PROCESS_KEY Process;
    unsigned char  Direction;      /* one of AEGIS_NET_DIRECTION             */
    unsigned char  Family;         /* 4 or 6                                  */
    unsigned char  Protocol;       /* IPPROTO_TCP (6), IPPROTO_UDP (17), ...  */
    unsigned char  KeyResolved;    /* 1 if Process.StartKey is meaningful     */
    unsigned short LocalPort;      /* host order                              */
    unsigned short RemotePort;
    unsigned char  LocalAddress[16];
    unsigned char  RemoteAddress[16];
} AEGIS_NET_EVENT, *PAEGIS_NET_EVENT;

#pragma pack(pop)

/* Largest event the ring will accept. The payload term tracks whichever event
 * type is widest as new ones are added. */
#define AEGIS_MAX2(a, b) ((a) > (b) ? (a) : (b))

#define AEGIS_LARGEST_PAYLOAD                       \
    AEGIS_MAX2(sizeof(AEGIS_FILE_EVENT),            \
               AEGIS_MAX2(sizeof(AEGIS_PROCESS_EVENT), sizeof(AEGIS_IMAGE_EVENT)))

#define AEGIS_MAX_EVENT_SIZE \
    (sizeof(AEGIS_EVENT_HEADER) + AEGIS_LARGEST_PAYLOAD + 64u)
