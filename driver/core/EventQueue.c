/*
 * EventQueue.c - bounded FIFO of variable-length events, guarded by a spinlock.
 *
 * Producers run inside kernel callbacks, possibly at DISPATCH_LEVEL; the reader
 * is a user-mode pull at PASSIVE_LEVEL. A spinlock is the right primitive to
 * bridge them, and a hard cap keeps a busy system from exhausting non-paged pool.
 */
#include "EventQueue.h"

#define AEGIS_TAG         'sigA'   /* 'Agis' in pool tracking */
#define AEGIS_MAX_QUEUED  4096     /* drop-oldest cap to bound non-paged memory */
#define AEGIS_MAX_EVENT   AEGIS_MAX_EVENT_SIZE

typedef struct _AEGIS_QUEUE_ENTRY {
    LIST_ENTRY ListEntry;
    USHORT     Bytes;        /* valid bytes in Data (header + payload) */
    UCHAR      Data[1];      /* AEGIS_EVENT_HEADER followed by payload  */
} AEGIS_QUEUE_ENTRY, *PAEGIS_QUEUE_ENTRY;

static LIST_ENTRY g_Queue;
static KSPIN_LOCK g_Lock;
static LONG       g_Count    = 0;
static ULONG      g_Sequence = 0;

/* Eviction bookkeeping, all touched only under g_Lock. The reader turns this
 * into an AegisEvtDropped record and resets it, so a hole in the stream is
 * stated rather than left for the server to infer from Sequence gaps. */
static ULONG g_DropCount   = 0;
static ULONG g_DropFirst   = 0;
static ULONG g_DropLast    = 0;

void
AegisQueueInit(void)
{
    InitializeListHead(&g_Queue);
    KeInitializeSpinLock(&g_Lock);
    g_Count = 0;
    g_Sequence = 0;
    g_DropCount = 0;
    g_DropFirst = 0;
    g_DropLast = 0;
}

void
AegisQueueDrain(void)
{
    KIRQL irql;
    LIST_ENTRY local;

    InitializeListHead(&local);

    /* Detach the whole list under the lock, then free outside it. */
    KeAcquireSpinLock(&g_Lock, &irql);
    while (!IsListEmpty(&g_Queue)) {
        InsertTailList(&local, RemoveHeadList(&g_Queue));
    }
    g_Count = 0;
    g_DropCount = 0;
    KeReleaseSpinLock(&g_Lock, irql);

    while (!IsListEmpty(&local)) {
        PAEGIS_QUEUE_ENTRY e =
            CONTAINING_RECORD(RemoveHeadList(&local), AEGIS_QUEUE_ENTRY, ListEntry);
        ExFreePoolWithTag(e, AEGIS_TAG);
    }
}

void
AegisPublish(unsigned short type, const void *payload, unsigned short payloadLen)
{
    USHORT total;
    SIZE_T allocSize;
    PAEGIS_QUEUE_ENTRY entry;
    PAEGIS_EVENT_HEADER hdr;
    KIRQL irql;
    PAEGIS_QUEUE_ENTRY evicted = NULL;

    /* Reject oversize payloads before the width-limited arithmetic below:
     * test payloadLen itself, since header + payloadLen could otherwise wrap
     * the USHORT 'total' and slip past the cap. */
    if (payloadLen > AEGIS_MAX_EVENT - sizeof(AEGIS_EVENT_HEADER)) {
        return;   /* payload larger than we are willing to carry */
    }

    total = (USHORT)(sizeof(AEGIS_EVENT_HEADER) + payloadLen);
    allocSize = FIELD_OFFSET(AEGIS_QUEUE_ENTRY, Data) + total;

    /* Build the entry outside the lock - allocation and copy don't need it,
     * and we want to hold the spinlock for as few instructions as possible. */
    entry = (PAEGIS_QUEUE_ENTRY)ExAllocatePool2(POOL_FLAG_NON_PAGED, allocSize, AEGIS_TAG);
    if (entry == NULL) {
        return;
    }
    entry->Bytes = total;

    hdr = (PAEGIS_EVENT_HEADER)entry->Data;
    hdr->Size = total;
    hdr->Type = type;
    KeQuerySystemTime(&hdr->Timestamp);

    if (payloadLen != 0 && payload != NULL) {
        RtlCopyMemory(entry->Data + sizeof(AEGIS_EVENT_HEADER), payload, payloadLen);
    }

    KeAcquireSpinLock(&g_Lock, &irql);
    hdr->Sequence = ++g_Sequence;
    if (g_Count >= AEGIS_MAX_QUEUED) {
        /* Full: make room by dropping the oldest. A slow reader loses history,
         * never the newest activity, and the producer never blocks. */
        PAEGIS_EVENT_HEADER lost;

        evicted = CONTAINING_RECORD(RemoveHeadList(&g_Queue), AEGIS_QUEUE_ENTRY, ListEntry);
        g_Count--;

        lost = (PAEGIS_EVENT_HEADER)evicted->Data;
        if (g_DropCount == 0) {
            g_DropFirst = lost->Sequence;
        }
        g_DropLast = lost->Sequence;
        g_DropCount++;
    }
    InsertTailList(&g_Queue, &entry->ListEntry);
    g_Count++;
    KeReleaseSpinLock(&g_Lock, irql);

    if (evicted != NULL) {
        ExFreePoolWithTag(evicted, AEGIS_TAG);
    }
}

ULONG
AegisQueuePull(void *buffer, ULONG bufferLen)
{
    UCHAR *out = (UCHAR *)buffer;
    LIST_ENTRY local;
    ULONG selected = 0;
    ULONG written = 0;
    KIRQL irql;
    ULONG dropCount, dropFirst, dropLast;

    InitializeListHead(&local);

    /* Detach a complete batch while holding the lock. Copying and freeing can
     * then happen at the caller's IRQL without making producers spin. */
    KeAcquireSpinLock(&g_Lock, &irql);

    /* Claim any eviction tally first, so the record we emit describes exactly
     * the drops that happened before the events in this batch. */
    dropCount = g_DropCount;
    dropFirst = g_DropFirst;
    dropLast  = g_DropLast;
    g_DropCount = 0;

    /* The caller guarantees room for one largest-event, so the drop record -
     * far smaller than that - always fits ahead of the batch. */
    if (dropCount != 0) {
        written = sizeof(AEGIS_EVENT_HEADER) + sizeof(AEGIS_DROP_EVENT);
    }

    while (!IsListEmpty(&g_Queue)) {
        PAEGIS_QUEUE_ENTRY e;

        /* Peek the head size; only dequeue if the whole event fits, so we never
         * hand the caller a half-event. The rest waits for the next pull. */
        e = CONTAINING_RECORD(g_Queue.Flink, AEGIS_QUEUE_ENTRY, ListEntry);
        if (e->Bytes > bufferLen - written - selected) {
            break;
        }
        InsertTailList(&local, RemoveHeadList(&g_Queue));
        g_Count--;
        selected += e->Bytes;
    }

    /* Numbered inside the lock like any other event, so the stream stays
     * monotonic; FirstDropped/LastDropped describe the gap it stands in for. */
    if (dropCount != 0) {
        PAEGIS_EVENT_HEADER hdr = (PAEGIS_EVENT_HEADER)out;
        PAEGIS_DROP_EVENT drop = (PAEGIS_DROP_EVENT)(hdr + 1);

        hdr->Size = (USHORT)written;
        hdr->Type = AegisEvtDropped;
        hdr->Sequence = ++g_Sequence;
        KeQuerySystemTime(&hdr->Timestamp);

        drop->Count        = dropCount;
        drop->FirstDropped = dropFirst;
        drop->LastDropped  = dropLast;
        drop->Reserved     = 0;
    }

    KeReleaseSpinLock(&g_Lock, irql);

    while (!IsListEmpty(&local)) {
        PAEGIS_QUEUE_ENTRY e =
            CONTAINING_RECORD(RemoveHeadList(&local), AEGIS_QUEUE_ENTRY, ListEntry);
        RtlCopyMemory(out + written, e->Data, e->Bytes);
        written += e->Bytes;
        ExFreePoolWithTag(e, AEGIS_TAG);
    }

    return written;
}
