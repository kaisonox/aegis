/*
 * ProcessTable.h - PID -> process start key, usable from a DISPATCH_LEVEL callback.
 *
 * A callback handed only a PID cannot name the process instance it belongs to:
 * PsLookupProcessByProcessId, the way to turn a PID into a PEPROCESS and then a
 * start key, is PASSIVE_LEVEL only. This table holds the answer instead, written
 * by whoever does have a PEPROCESS and read under a spinlock at any IRQL up to
 * DISPATCH_LEVEL.
 *
 * It only knows what it has been told. There is no documented way to walk the
 * process list at load time, so a process that was running before the driver
 * and has never been inserted stays unresolved.
 *
 * Fixed storage, no allocation at all: a bounded table cannot fail an insert at
 * an awkward moment, and the one failure it does have - running out of entries -
 * is counted rather than hidden.
 */
#pragma once
#include <ntddk.h>
#include "AegisDriverProtocol.h"

void AegisProcessTableInit(void);
void AegisProcessTableReset(void);

/* Record (or refresh) an instance. Safe at <= DISPATCH_LEVEL. */
void AegisProcessTableInsert(_In_ const AEGIS_PROCESS_KEY *key);

/* Forget a PID at process exit, so a recycled PID cannot inherit a stale key. */
void AegisProcessTableRemove(_In_ unsigned long processId);

/*
 * Fill key for a PID. Returns TRUE if StartKey is real.
 *
 * On a miss it fills ProcessId and leaves StartKey zero: a PID with no key is
 * still useful, a wrong key is not. A caller that happens to be at
 * PASSIVE_LEVEL gets one more chance, the object manager, before that.
 */
BOOLEAN AegisProcessTableLookup(_In_ unsigned long processId,
                                _Out_ PAEGIS_PROCESS_KEY key);
