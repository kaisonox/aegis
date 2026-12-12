/*
 * Agent.c - AegisAgent.exe: reads the event stream from AegisMon and prints it.
 *
 * Pulls a packed buffer of events via IOCTL_AEGIS_GET_EVENTS, walks it by
 * header->Size, and hands each event to a sink. Printing is one sink; shipping
 * to an analysis server will be another, which is why walking the stream and
 * formatting it are separate functions rather than one switch.
 */
#include <windows.h>
#include <winioctl.h>
#include <stdio.h>
#include <stdlib.h>
#include "AegisDriverProtocol.h"

#define READ_BUFFER (64u * 1024u)   /* unsigned: matches DeviceIoControl's DWORD size arg */
#define IDLE_SLEEP_MS 200           /* nothing queued: back off before polling again */

C_ASSERT(READ_BUFFER >= AEGIS_MAX_EVENT_SIZE);

/* A consumer of one event. The stream walk knows nothing about what happens
 * next, so adding a destination does not touch the parsing. */
typedef void (*AEGIS_EVENT_SINK)(const AEGIS_EVENT_HEADER *evt);

/* Render the event header's system-time stamp as local HH:MM:SS.mmm. */
static void
FormatTimestamp(LARGE_INTEGER systemTime, char *out, size_t cap)
{
    FILETIME ft, local;
    SYSTEMTIME st;

    ft.dwLowDateTime  = systemTime.LowPart;
    ft.dwHighDateTime = (DWORD)systemTime.HighPart;

    if (FileTimeToLocalFileTime(&ft, &local) && FileTimeToSystemTime(&local, &st)) {
        _snprintf_s(out, cap, _TRUNCATE, "%02u:%02u:%02u.%03u",
                    st.wHour, st.wMinute, st.wSecond, st.wMilliseconds);
    } else {
        _snprintf_s(out, cap, _TRUNCATE, "--:--:--.---");
    }
}

static const char *
FileActionName(unsigned char action)
{
    switch (action) {
    case AegisFileCreated:     return "CREATE ";
    case AegisFileOverwritten: return "OVERWRT";
    case AegisFileWritten:     return "WRITE  ";
    case AegisFileRenamed:     return "RENAME ";
    case AegisFileDeleted:     return "DELETE ";
    case AegisFileTruncated:   return "SETLEN ";
    default:                   return "?      ";
    }
}

static const char *
ProtocolName(unsigned char protocol)
{
    switch (protocol) {
    case 1:   return "icmp";
    case 6:   return "tcp";
    case 17:  return "udp";
    case 58:  return "icmp6";
    default:  return "ip";
    }
}

/* Render an address the driver already put in network byte order. IPv6 is
 * printed in full rather than with :: run compression - longer, but it never
 * needs to be un-abbreviated before matching it against anything. */
static void
FormatAddress(const unsigned char *addr, unsigned char family, char *out, size_t cap)
{
    if (family == 4) {
        _snprintf_s(out, cap, _TRUNCATE, "%u.%u.%u.%u",
                    addr[0], addr[1], addr[2], addr[3]);
    } else {
        _snprintf_s(out, cap, _TRUNCATE,
                    "%02x%02x:%02x%02x:%02x%02x:%02x%02x:"
                    "%02x%02x:%02x%02x:%02x%02x:%02x%02x",
                    addr[0], addr[1], addr[2],  addr[3],  addr[4],  addr[5],
                    addr[6], addr[7], addr[8],  addr[9],  addr[10], addr[11],
                    addr[12], addr[13], addr[14], addr[15]);
    }
}

static void
PrintEvent(const AEGIS_EVENT_HEADER *evt)
{
    char ts[16];
    FormatTimestamp(evt->Timestamp, ts, sizeof(ts));

    switch (evt->Type) {
    case AegisEvtProcessCreate: {
        const AEGIS_PROCESS_EVENT *p = (const AEGIS_PROCESS_EVENT *)(evt + 1);
        if (evt->Size < sizeof(*evt) + sizeof(*p) ||
            p->ImagePathLength >= AEGIS_MAX_PATH) {
            fprintf(stderr, "[%s] malformed process-create event (%u bytes)\n",
                    ts, evt->Size);
            break;
        }
        /* Only the display is abbreviated: the low half of the start key is
         * enough to match two lines by eye, and the full value goes on the wire. */
        printf("[%s] #%-5lu CREATE  pid=%-6lu ppid=%-6lu creator=%-6lu key=%08lx %.*ls%s\n",
               ts, evt->Sequence, p->Process.ProcessId, p->ParentProcessId,
               p->CreatingProcessId, (unsigned long)(p->Process.StartKey & 0xFFFFFFFFull),
               (int)p->ImagePathLength, p->ImagePath,
               p->ImagePathExact ? "" : " [partial-name]");
        break;
    }
    case AegisEvtProcessExit: {
        const AEGIS_PROCESS_EVENT *p = (const AEGIS_PROCESS_EVENT *)(evt + 1);
        if (evt->Size < sizeof(*evt) + sizeof(*p)) {
            fprintf(stderr, "[%s] malformed process-exit event (%u bytes)\n",
                    ts, evt->Size);
            break;
        }
        printf("[%s] #%-5lu EXIT    pid=%-6lu key=%08lx\n", ts, evt->Sequence,
               p->Process.ProcessId,
               (unsigned long)(p->Process.StartKey & 0xFFFFFFFFull));
        break;
    }
    case AegisEvtThreadCreate: {
        const AEGIS_THREAD_EVENT *t = (const AEGIS_THREAD_EVENT *)(evt + 1);
        if (evt->Size < sizeof(*evt) + sizeof(*t)) {
            fprintf(stderr, "[%s] malformed thread-create event (%u bytes)\n",
                    ts, evt->Size);
            break;
        }
        printf("[%s] #%-5lu THREAD  pid=%-6lu tid=%-6lu creator=%-6lu%s\n",
               ts, evt->Sequence, t->ProcessId, t->ThreadId,
               t->CreatingProcessId, t->Remote ? "  [remote]" : "");
        break;
    }
    case AegisEvtThreadExit: {
        const AEGIS_THREAD_EVENT *t = (const AEGIS_THREAD_EVENT *)(evt + 1);
        if (evt->Size < sizeof(*evt) + sizeof(*t)) {
            fprintf(stderr, "[%s] malformed thread-exit event (%u bytes)\n",
                    ts, evt->Size);
            break;
        }
        printf("[%s] #%-5lu TEXIT   pid=%-6lu tid=%-6lu\n",
               ts, evt->Sequence, t->ProcessId, t->ThreadId);
        break;
    }
    case AegisEvtImageLoad: {
        const AEGIS_IMAGE_EVENT *im = (const AEGIS_IMAGE_EVENT *)(evt + 1);
        if (evt->Size < sizeof(*evt) + sizeof(*im) ||
            im->ImagePathLength >= AEGIS_MAX_PATH) {
            fprintf(stderr, "[%s] malformed image-load event (%u bytes)\n",
                    ts, evt->Size);
            break;
        }
        printf("[%s] #%-5lu IMAGE   pid=%-6lu base=0x%016llx %.*ls%s%s\n",
               ts, evt->Sequence, im->ProcessId, im->ImageBase,
               (int)im->ImagePathLength, im->ImagePath,
               im->SystemModeImage ? "  [kernel]" : "",
               im->ImagePathExact ? "" : " [partial-name]");
        break;
    }
    case AegisEvtFileOp: {
        const AEGIS_FILE_EVENT *f = (const AEGIS_FILE_EVENT *)(evt + 1);
        if (evt->Size < sizeof(*evt) + sizeof(*f) ||
            f->PathLength >= AEGIS_MAX_PATH || f->TargetLength >= AEGIS_MAX_PATH) {
            fprintf(stderr, "[%s] malformed file event (%u bytes)\n", ts, evt->Size);
            break;
        }
        printf("[%s] #%-5lu FILE    %s pid=%-6lu key=%08lx %.*ls%s",
               ts, evt->Sequence, FileActionName(f->Action), f->Process.ProcessId,
               (unsigned long)(f->Process.StartKey & 0xFFFFFFFFull),
               (int)f->PathLength, f->Path,
               f->PathExact ? "" : " [partial-name]");
        if (f->Action == AegisFileRenamed && f->TargetLength != 0) {
            printf("  ->  %.*ls%s", (int)f->TargetLength, f->Target,
                   f->TargetExact ? "" : " [leaf-only]");
        } else if (f->Action == AegisFileTruncated) {
            printf("  =%llu", f->Length);
        } else if (f->Action == AegisFileWritten) {
            /* A negative offset is the append sentinel, not a position. */
            if (f->Offset < 0) {
                printf("  @append+%llu", f->Length);
            } else {
                printf("  @%lld+%llu", f->Offset, f->Length);
            }
        }
        printf("\n");
        break;
    }
    case AegisEvtNetConn: {
        const AEGIS_NET_EVENT *n = (const AEGIS_NET_EVENT *)(evt + 1);
        char local[48], remote[48];

        if (evt->Size < sizeof(*evt) + sizeof(*n)) {
            fprintf(stderr, "[%s] malformed net event (%u bytes)\n", ts, evt->Size);
            break;
        }

        FormatAddress(n->LocalAddress,  n->Family, local,  sizeof(local));
        FormatAddress(n->RemoteAddress, n->Family, remote, sizeof(remote));

        /* Local first, then remote, whichever direction it is: the question
         * asked of this data is almost always "who on this machine", and that
         * is the local side. */
        printf("[%s] #%-5lu NET     %-3s %-5s pid=%-6lu key=%08lx %s:%u -> %s:%u%s\n",
               ts, evt->Sequence,
               n->Direction == AegisNetOutbound ? "out" : "in",
               ProtocolName(n->Protocol), n->Process.ProcessId,
               (unsigned long)(n->Process.StartKey & 0xFFFFFFFFull),
               local, n->LocalPort, remote, n->RemotePort,
               n->KeyResolved ? "" : "  [pid-only]");
        break;
    }
    case AegisEvtDropped: {
        const AEGIS_DROP_EVENT *d = (const AEGIS_DROP_EVENT *)(evt + 1);
        if (evt->Size < sizeof(*evt) + sizeof(*d)) {
            fprintf(stderr, "[%s] malformed drop event (%u bytes)\n", ts, evt->Size);
            break;
        }
        /* Not a warning about this agent being slow so much as a statement of
         * what the stream no longer contains. */
        fprintf(stderr, "[%s] #%-5lu DROPPED %lu events (#%lu..#%lu lost)\n",
                ts, evt->Sequence, d->Count, d->FirstDropped, d->LastDropped);
        break;
    }
    default:
        printf("[%s] #%-5lu type=%u (%u bytes)\n", ts, evt->Sequence, evt->Type, evt->Size);
        break;
    }
}

/* Walk one packed batch. Each event starts with a header whose Size spans
 * header + payload, so Size is also the stride to the next one. */
static void
WalkBatch(const unsigned char *buf, DWORD bytes, AEGIS_EVENT_SINK sink)
{
    DWORD off = 0;

    while (off + sizeof(AEGIS_EVENT_HEADER) <= bytes) {
        const AEGIS_EVENT_HEADER *evt = (const AEGIS_EVENT_HEADER *)(buf + off);
        if (evt->Size < sizeof(AEGIS_EVENT_HEADER) || off + evt->Size > bytes) {
            break;   /* malformed / truncated - stop walking this batch */
        }
        sink(evt);
        off += evt->Size;
    }
}

/* Confirm the driver speaks the contract this binary was compiled against. A
 * mismatched stream is still well-formed - the agent would read the wrong bytes
 * out of each payload and print plausible nonsense - so ask before parsing. */
static BOOL
CheckVersion(HANDLE h)
{
    AEGIS_VERSION_INFO ver = { 0 };
    DWORD returned = 0;

    if (!DeviceIoControl(h, IOCTL_AEGIS_GET_VERSION, NULL, 0,
                         &ver, sizeof(ver), &returned, NULL) ||
        returned < sizeof(ver)) {
        fprintf(stderr, "Driver did not answer the version query (error %lu). "
                        "It predates protocol %u.\n",
                GetLastError(), AEGIS_PROTOCOL_VERSION);
        return FALSE;
    }

    if (ver.Protocol != AEGIS_PROTOCOL_VERSION) {
        fprintf(stderr, "Protocol mismatch: driver speaks %lu, agent speaks %u. "
                        "Rebuild both from the same tree.\n",
                ver.Protocol, AEGIS_PROTOCOL_VERSION);
        return FALSE;
    }

    if (ver.LargestEvent > READ_BUFFER) {
        fprintf(stderr, "Driver's largest event (%lu bytes) exceeds this agent's "
                        "buffer (%u bytes).\n", ver.LargestEvent, READ_BUFFER);
        return FALSE;
    }

    return TRUE;
}

int main(void)
{
    HANDLE h = CreateFileA(AEGIS_USERMODE_PATH, GENERIC_READ, 0, NULL,
                           OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        fprintf(stderr, "Cannot open %s (error %lu). Is AegisMon loaded, "
                        "and are you running elevated?\n",
                AEGIS_USERMODE_PATH, GetLastError());
        return 1;
    }

    if (!CheckVersion(h)) {
        CloseHandle(h);
        return 1;
    }

    unsigned char *buf = (unsigned char *)malloc(READ_BUFFER);
    if (buf == NULL) {
        CloseHandle(h);
        return 1;
    }

    printf("AegisAgent: streaming process, thread, image, file, and network events "
           "(protocol %u). Ctrl+C to stop.\n", AEGIS_PROTOCOL_VERSION);

    for (;;) {
        DWORD returned = 0;
        BOOL ok = DeviceIoControl(h, IOCTL_AEGIS_GET_EVENTS, NULL, 0,
                                  buf, READ_BUFFER, &returned, NULL);
        if (!ok) {
            fprintf(stderr, "DeviceIoControl failed (error %lu)\n", GetLastError());
            break;
        }

        WalkBatch(buf, returned, PrintEvent);

        if (returned == 0) {
            Sleep(IDLE_SLEEP_MS);   /* idle: nothing queued */
        }
    }

    free(buf);
    CloseHandle(h);
    return 0;
}
