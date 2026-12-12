/*
 * ProcessTable.c - the PID -> start key map described in ProcessTable.h.
 *
 * Chained buckets over a fixed entry pool, threaded by index rather than by
 * pointer: the free list and the bucket chains share the same Next field, so
 * insert and remove are a few index swaps with no allocation and no tombstones.
 * One spinlock covers the whole table, which is enough for something written
 * once per process and read once per lookup.
 */
/* ntifs.h, not ntddk.h, and first: PsLookupProcessByProcessId is declared only
 * there, and ntddk.h stands down when _NTIFS_ is already defined. */
#include <ntifs.h>

#include "ProcessTable.h"
#include "ProcessKey.h"

#define AEGIS_PT_BUCKETS 256                /* power of two: see AegisPtHash */
#define AEGIS_PT_ENTRIES 1024               /* far more processes than a machine runs */
#define AEGIS_PT_NIL     (-1)

typedef struct _AEGIS_PT_ENTRY {
    ULONG     ProcessId;
    ULONGLONG StartKey;
    LONG      Next;
} AEGIS_PT_ENTRY;

static AEGIS_PT_ENTRY g_Entries[AEGIS_PT_ENTRIES];
static LONG           g_Buckets[AEGIS_PT_BUCKETS];
static LONG           g_Free;
static KSPIN_LOCK     g_Lock;

/* Inserts refused because the pool was full, reported on reset. */
static ULONG g_Exhausted;

/* PIDs are multiples of four, so the low bits carry no entropy. */
static ULONG
AegisPtHash(ULONG processId)
{
    return (processId >> 2) & (AEGIS_PT_BUCKETS - 1);
}

void
AegisProcessTableInit(void)
{
    LONG i;

    KeInitializeSpinLock(&g_Lock);

    for (i = 0; i < AEGIS_PT_BUCKETS; i++) {
        g_Buckets[i] = AEGIS_PT_NIL;
    }
    for (i = 0; i < AEGIS_PT_ENTRIES; i++) {
        g_Entries[i].ProcessId = 0;
        g_Entries[i].StartKey  = 0;
        g_Entries[i].Next      = i + 1;
    }
    g_Entries[AEGIS_PT_ENTRIES - 1].Next = AEGIS_PT_NIL;
    g_Free = 0;
    g_Exhausted = 0;
}

void
AegisProcessTableReset(void)
{
    KIRQL irql;

    KeAcquireSpinLock(&g_Lock, &irql);
    if (g_Exhausted != 0) {
        DbgPrint("[AegisMon] process table ran out of entries %lu times\n", g_Exhausted);
    }
    KeReleaseSpinLock(&g_Lock, irql);

    AegisProcessTableInit();
}

/* Caller holds g_Lock. */
static AEGIS_PT_ENTRY *
AegisPtFind(ULONG processId)
{
    LONG i = g_Buckets[AegisPtHash(processId)];

    while (i != AEGIS_PT_NIL) {
        if (g_Entries[i].ProcessId == processId) {
            return &g_Entries[i];
        }
        i = g_Entries[i].Next;
    }
    return NULL;
}

/* Caller holds g_Lock. */
static void
AegisPtInsertLocked(ULONG processId, ULONGLONG startKey)
{
    AEGIS_PT_ENTRY *found = AegisPtFind(processId);
    ULONG bucket;
    LONG idx;

    if (found != NULL) {
        /* A PID seen twice without an exit in between: the newer instance is
         * the one a connection now belongs to. */
        found->StartKey = startKey;
        return;
    }

    if (g_Free == AEGIS_PT_NIL) {
        g_Exhausted++;
        return;
    }

    idx = g_Free;
    g_Free = g_Entries[idx].Next;

    bucket = AegisPtHash(processId);
    g_Entries[idx].ProcessId = processId;
    g_Entries[idx].StartKey  = startKey;
    g_Entries[idx].Next      = g_Buckets[bucket];
    g_Buckets[bucket] = idx;
}

void
AegisProcessTableInsert(const AEGIS_PROCESS_KEY *key)
{
    KIRQL irql;

    if (key->ProcessId == 0) {
        return;
    }

    KeAcquireSpinLock(&g_Lock, &irql);
    AegisPtInsertLocked(key->ProcessId, key->StartKey);
    KeReleaseSpinLock(&g_Lock, irql);
}

void
AegisProcessTableRemove(unsigned long processId)
{
    KIRQL irql;
    LONG *link;
    LONG i;

    KeAcquireSpinLock(&g_Lock, &irql);

    link = &g_Buckets[AegisPtHash(processId)];
    while ((i = *link) != AEGIS_PT_NIL) {
        if (g_Entries[i].ProcessId == processId) {
            *link = g_Entries[i].Next;
            g_Entries[i].ProcessId = 0;
            g_Entries[i].StartKey  = 0;
            g_Entries[i].Next      = g_Free;
            g_Free = i;
            break;
        }
        link = &g_Entries[i].Next;
    }

    KeReleaseSpinLock(&g_Lock, irql);
}

BOOLEAN
AegisProcessTableLookup(unsigned long processId, PAEGIS_PROCESS_KEY key)
{
    KIRQL irql;
    AEGIS_PT_ENTRY *found;
    AEGIS_PROCESS_KEY resolved;
    PEPROCESS process = NULL;

    key->ProcessId = processId;
    key->Reserved  = 0;
    key->StartKey  = 0;

    if (processId == 0) {
        return FALSE;
    }

    KeAcquireSpinLock(&g_Lock, &irql);
    found = AegisPtFind(processId);
    if (found != NULL) {
        key->StartKey = found->StartKey;
    }
    KeReleaseSpinLock(&g_Lock, irql);

    if (found != NULL) {
        return TRUE;
    }

    /* The object manager still knows the answer, but asking is PASSIVE_LEVEL
     * only, so most misses end here. */
    if (KeGetCurrentIrql() != PASSIVE_LEVEL) {
        return FALSE;
    }

    if (!NT_SUCCESS(PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)processId, &process))) {
        return FALSE;
    }

    AegisSetProcessKey(&resolved, process);
    ObDereferenceObject(process);

    /* PsGetProcessId on the looked-up object must agree with what was asked
     * for; trusting the lookup over the argument would attach a key to the
     * wrong PID if it ever did not. */
    if (resolved.ProcessId != processId) {
        return FALSE;
    }

    AegisProcessTableInsert(&resolved);
    key->StartKey = resolved.StartKey;
    return TRUE;
}
