/*
 * EventRing.c - the shared ring and the IRPs that wait on it.
 *
 * Three mechanisms live here, and they are independent of each other:
 *
 *   1. The ring is one non-paged allocation, described by an MDL, mapped into
 *      the agent's address space. Nothing is copied on the way out.
 *
 *   2. Publishing is lock-free. A producer claims a byte range with one
 *      interlocked add to Producer, fills it, and commits by writing the
 *      record's Size last. Several CPUs can be mid-write at once; the reader
 *      stops at the first record whose Size is still zero.
 *
 *   3. A reader with nothing to do leaves an IRP here instead of polling. The
 *      first commit after that completes it.
 */
#include "EventRing.h"

#define AEGIS_RING_TAG    'rigA'                 /* 'Agir' in pool tracking */
#define AEGIS_RING_DATA   (4u * 1024u * 1024u)   /* power of two; see Consumer */
#define AEGIS_RING_HDR    PAGE_SIZE              /* records start on a page  */

/*
 * Every reservation is rounded up to one record header, which is what keeps the
 * padding at the end of a lap big enough to hold a header of its own: offsets
 * stay aligned to this, so the bytes left before the end are a multiple of it
 * and never fewer than one header. The rounding lands inside the record, after
 * the payload, where a reader that trusts Size as a stride never looks.
 */
#define AEGIS_RECORD_ALIGN ((ULONG)sizeof(AEGIS_EVENT_HEADER))
#define AEGIS_ROUND_UP(n) (((n) + (AEGIS_RECORD_ALIGN - 1)) & ~(AEGIS_RECORD_ALIGN - 1))

C_ASSERT((AEGIS_RING_DATA & (AEGIS_RING_DATA - 1)) == 0);
C_ASSERT(AEGIS_RING_HDR >= sizeof(AEGIS_RING_HEADER));
C_ASSERT(AEGIS_RING_DATA % AEGIS_RECORD_ALIGN == 0);

static PVOID               g_Base    = NULL;   /* kernel VA of the allocation */
static PMDL                g_Mdl     = NULL;
static PAEGIS_RING_HEADER  g_Ring    = NULL;   /* == g_Base, typed            */
static PUCHAR              g_Data    = NULL;   /* g_Base + AEGIS_RING_HDR     */
static volatile LONG       g_Sequence = 0;

/* The one mapping, and the process it belongs to. */
static PVOID        g_UserBase = NULL;
static PEPROCESS    g_UserProc = NULL;
static PFILE_OBJECT g_UserFile = NULL;

/* IRPs parked by AegisRingWait. */
static LIST_ENTRY g_Waiters;
static KSPIN_LOCK g_WaitLock;

/* ------------------------------------------------------------- lifecycle -- */

NTSTATUS
AegisRingInit(void)
{
    InitializeListHead(&g_Waiters);
    KeInitializeSpinLock(&g_WaitLock);

    g_Base = ExAllocatePool2(POOL_FLAG_NON_PAGED, AEGIS_RING_HDR + AEGIS_RING_DATA,
                             AEGIS_RING_TAG);
    if (g_Base == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    /* MmBuildMdlForNonPagedPool fills in the physical pages of an allocation
     * that is already resident, which is the only reason the ring has to come
     * from non-paged pool rather than anywhere convenient. */
    g_Mdl = IoAllocateMdl(g_Base, AEGIS_RING_HDR + AEGIS_RING_DATA, FALSE, FALSE, NULL);
    if (g_Mdl == NULL) {
        ExFreePoolWithTag(g_Base, AEGIS_RING_TAG);
        g_Base = NULL;
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    MmBuildMdlForNonPagedPool(g_Mdl);

    g_Ring = (PAEGIS_RING_HEADER)g_Base;
    g_Data = (PUCHAR)g_Base + AEGIS_RING_HDR;

    g_Ring->Magic      = AEGIS_RING_MAGIC;
    g_Ring->HeaderSize = AEGIS_RING_HDR;
    g_Ring->DataSize   = AEGIS_RING_DATA;
    g_Ring->Producer   = 0;
    g_Ring->Consumer   = 0;
    g_Ring->Dropped    = 0;
    g_Sequence         = 0;

    return STATUS_SUCCESS;
}

void
AegisRingTeardown(void)
{
    AegisRingCancelAllWaiters();

    if (g_Mdl != NULL) {
        IoFreeMdl(g_Mdl);
        g_Mdl = NULL;
    }
    if (g_Base != NULL) {
        ExFreePoolWithTag(g_Base, AEGIS_RING_TAG);
        g_Base = NULL;
    }
    g_Ring = NULL;
    g_Data = NULL;
}

/* ---------------------------------------------------------------- mapping -- */

NTSTATUS
AegisRingMap(PFILE_OBJECT owner, PAEGIS_RING_INFO info)
{
    PVOID mapped = NULL;

    if (g_Mdl == NULL) {
        return STATUS_DEVICE_NOT_READY;
    }
    if (g_UserBase != NULL) {
        /* One reader. A second mapping would need a second Consumer, and the
         * ring has exactly one. */
        return STATUS_DEVICE_BUSY;
    }

    /* Raises rather than returns on failure, hence the guard. The mapping is
     * made in the caller's process because that is whose address space the
     * returned pointer has to be valid in. */
    __try {
        mapped = MmMapLockedPagesSpecifyCache(g_Mdl, UserMode, MmCached, NULL,
                                              FALSE, NormalPagePriority);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        mapped = NULL;
    }

    if (mapped == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    g_UserBase = mapped;
    g_UserProc = PsGetCurrentProcess();
    g_UserFile = owner;

    info->Address   = (unsigned __int64)(ULONG_PTR)mapped;
    info->TotalSize = AEGIS_RING_HDR + AEGIS_RING_DATA;
    info->Reserved  = 0;
    return STATUS_SUCCESS;
}

void
AegisRingUnmap(PFILE_OBJECT owner)
{
    if (g_UserBase == NULL) {
        return;
    }

    /* Cleanup arrives for every handle, not just the one that mapped. Releasing
     * the mapping on somebody else's cleanup would pull it out from under the
     * agent still using it. */
    if (owner != g_UserFile) {
        return;
    }

    /* MmUnmapLockedPages has to run against the address space it mapped into.
     * Cleanup arrives in the process that closed the handle, which is normally
     * the one that opened it; if it ever is not, leaving the mapping in place
     * is the lesser mistake. */
    if (PsGetCurrentProcess() != g_UserProc) {
        DbgPrint("[AegisMon] ring mapped by another process; leaving it\n");
        return;
    }

    MmUnmapLockedPages(g_UserBase, g_Mdl);
    g_UserBase = NULL;
    g_UserProc = NULL;
    g_UserFile = NULL;
}

/* --------------------------------------------------------------- waiting -- */

static DRIVER_CANCEL AegisCancelWait;

_Use_decl_annotations_
static void
AegisCancelWait(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    KIRQL irql;

    UNREFERENCED_PARAMETER(DeviceObject);

    /* The cancel spinlock is held on entry and has to go before ours, or two
     * locks are taken in two different orders by two different paths. */
    IoReleaseCancelSpinLock(Irp->CancelIrql);

    KeAcquireSpinLock(&g_WaitLock, &irql);
    RemoveEntryList(&Irp->Tail.Overlay.ListEntry);
    KeReleaseSpinLock(&g_WaitLock, irql);

    Irp->IoStatus.Status = STATUS_CANCELLED;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
}

static BOOLEAN
AegisRingHasData(void)
{
    return (g_Ring != NULL && g_Ring->Producer != g_Ring->Consumer);
}

NTSTATUS
AegisRingWait(PIRP Irp)
{
    KIRQL irql;

    if (g_Ring == NULL) {
        return STATUS_DEVICE_NOT_READY;
    }

    /* Answer now if there is anything to read. Without this a reader that
     * drains the ring and then waits would sleep through the records that
     * arrived between the two. */
    if (AegisRingHasData()) {
        return STATUS_SUCCESS;
    }

    KeAcquireSpinLock(&g_WaitLock, &irql);

    /* Re-check inside the lock: a commit between the test above and here would
     * otherwise wake nobody, because the waiter was not on the list yet. */
    if (AegisRingHasData()) {
        KeReleaseSpinLock(&g_WaitLock, irql);
        return STATUS_SUCCESS;
    }

    /*
     * Queue first, then arm cancellation. The other order is a real bug: the
     * cancel routine dequeues, so arming it before the IRP is on the list lets
     * it run against an entry that was never inserted.
     *
     * After arming, Irp->Cancel has to be re-read, because a cancel that
     * arrived before the routine was set will not call it. Whichever side
     * clears the routine with a non-NULL return owns the IRP from then on.
     */
    IoMarkIrpPending(Irp);
    InsertTailList(&g_Waiters, &Irp->Tail.Overlay.ListEntry);
    IoSetCancelRoutine(Irp, AegisCancelWait);

    if (Irp->Cancel && IoSetCancelRoutine(Irp, NULL) != NULL) {
        RemoveEntryList(&Irp->Tail.Overlay.ListEntry);
        KeReleaseSpinLock(&g_WaitLock, irql);

        Irp->IoStatus.Status = STATUS_CANCELLED;
        Irp->IoStatus.Information = 0;
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
        return STATUS_PENDING;
    }

    KeReleaseSpinLock(&g_WaitLock, irql);
    return STATUS_PENDING;
}

/*
 * Take the first waiter this path is allowed to complete.
 *
 * Claiming comes before dequeuing, and that order is the whole correctness
 * argument: IoSetCancelRoutine returning non-NULL means the cancel routine will
 * not run, so the entry is ours to remove. Returning NULL means it is already
 * running and will remove the entry itself - dequeuing first would hand it a
 * list entry that had been unlinked twice.
 *
 * 'from' walks past the IRPs that belong to their cancel routines rather than
 * stopping at the first one, which is what makes draining the whole list work.
 */
static PIRP
AegisClaimWaiter(PLIST_ENTRY from)
{
    PLIST_ENTRY entry = from->Flink;

    while (entry != &g_Waiters) {
        PIRP irp = CONTAINING_RECORD(entry, IRP, Tail.Overlay.ListEntry);
        PLIST_ENTRY next = entry->Flink;

        if (IoSetCancelRoutine(irp, NULL) != NULL) {
            RemoveEntryList(entry);
            return irp;
        }
        entry = next;
    }
    return NULL;
}

/* Complete one waiter, if any. Called from the publish path, so it has to be
 * safe at DISPATCH_LEVEL - which IoCompleteRequest is. */
static void
AegisWakeOne(void)
{
    KIRQL irql;
    PIRP irp;

    KeAcquireSpinLock(&g_WaitLock, &irql);
    irp = AegisClaimWaiter(&g_Waiters);
    KeReleaseSpinLock(&g_WaitLock, irql);

    if (irp != NULL) {
        irp->IoStatus.Status = STATUS_SUCCESS;
        irp->IoStatus.Information = 0;
        IoCompleteRequest(irp, IO_NO_INCREMENT);
    }
}

void
AegisRingCancelAllWaiters(void)
{
    for (;;) {
        KIRQL irql;
        PIRP irp;

        KeAcquireSpinLock(&g_WaitLock, &irql);
        irp = AegisClaimWaiter(&g_Waiters);
        KeReleaseSpinLock(&g_WaitLock, irql);

        if (irp == NULL) {
            /* What is left, if anything, belongs to cancel routines that are
             * already running and will complete it themselves. */
            break;
        }

        irp->IoStatus.Status = STATUS_CANCELLED;
        irp->IoStatus.Information = 0;
        IoCompleteRequest(irp, IO_NO_INCREMENT);
    }
}

/* ------------------------------------------------------------ publishing -- */

static void
AegisCountDrop(ULONG sequence)
{
    if (InterlockedIncrement((volatile LONG *)&g_Ring->Dropped) == 1) {
        g_Ring->DroppedFirst = sequence;
    }
    g_Ring->DroppedLast = sequence;
}

void
AegisPublish(unsigned short type, const void *payload, unsigned short payloadLen)
{
    ULONG total = AEGIS_ROUND_UP((ULONG)sizeof(AEGIS_EVENT_HEADER) + payloadLen);
    ULONG sequence;
    ULONGLONG claim;
    ULONG offset;
    ULONG pad = 0;
    PAEGIS_EVENT_HEADER hdr;
    LARGE_INTEGER now;

    if (g_Ring == NULL || total > AEGIS_MAX_EVENT_SIZE) {
        return;
    }

    sequence = (ULONG)InterlockedIncrement(&g_Sequence);

    for (;;) {
        ULONGLONG producer = (ULONGLONG)ReadAcquire64((volatile LONG64 *)&g_Ring->Producer);
        ULONGLONG consumer = (ULONGLONG)ReadAcquire64((volatile LONG64 *)&g_Ring->Consumer);

        offset = (ULONG)(producer & (AEGIS_RING_DATA - 1));

        /* A record is never split across the end of the data area: if it would
         * be, the tail is claimed as padding in the same reservation and the
         * record itself starts at zero. One claim, so no other producer can
         * slip into the gap. */
        pad = (offset + total > AEGIS_RING_DATA) ? (AEGIS_RING_DATA - offset) : 0;

        if ((producer - consumer) + pad + total > AEGIS_RING_DATA) {
            AegisCountDrop(sequence);
            return;
        }

        claim = (ULONGLONG)InterlockedCompareExchange64(
                    (volatile LONG64 *)&g_Ring->Producer,
                    (LONG64)(producer + pad + total), (LONG64)producer);
        if (claim == producer) {
            break;
        }
        /* Another producer claimed first; the arithmetic depends on where we
         * land, so it is all redone rather than adjusted. */
    }

    if (pad != 0) {
        PAEGIS_EVENT_HEADER filler = (PAEGIS_EVENT_HEADER)(g_Data + offset);

        /* Padding carries no payload, so there is nothing to order before its
         * Size; it is written whole. */
        filler->Type      = AegisEvtPadding;
        filler->Sequence  = sequence;
        filler->Timestamp.QuadPart = 0;
        KeMemoryBarrier();
        filler->Size = (unsigned short)pad;

        offset = 0;
    }

    KeQuerySystemTime(&now);

    hdr = (PAEGIS_EVENT_HEADER)(g_Data + offset);
    hdr->Type      = type;
    hdr->Sequence  = sequence;
    hdr->Timestamp = now;
    if (payloadLen != 0 && payload != NULL) {
        RtlCopyMemory(hdr + 1, payload, payloadLen);
    }

    /* Size last, and not before everything above is visible: the reader takes a
     * non-zero Size as the record being finished. */
    KeMemoryBarrier();
    hdr->Size = (unsigned short)total;

    AegisWakeOne();
}

BOOLEAN
AegisRingIsMapped(void)
{
    return (g_UserBase != NULL);
}
