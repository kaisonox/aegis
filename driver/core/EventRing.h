/*
 * EventRing.h - the driver's event pipeline: a shared ring plus a wakeup.
 *
 * Monitor modules translate a kernel callback into a payload and call
 * AegisPublish(). The record lands in memory the agent has mapped and reads
 * directly, so publishing costs one reservation and one copy rather than a copy
 * into the queue and another into an IOCTL buffer.
 *
 * Reading is the agent's job; the driver's half of it is AegisRingWait, which
 * holds an IRP until there is something to read instead of answering "nothing"
 * to a poll.
 */
#pragma once
#include <ntddk.h>
#include "AegisDriverProtocol.h"

NTSTATUS AegisRingInit(void);
void     AegisRingTeardown(void);

/*
 * Wrap 'payload' (payloadLen bytes, may be NULL if 0) in an AEGIS_EVENT_HEADER
 * of the given type and publish it. Safe at <= DISPATCH_LEVEL. An event with no
 * room is counted in the ring header, not queued elsewhere.
 */
void AegisPublish(unsigned short type, const void *payload, unsigned short payloadLen);

/*
 * Map the ring into the calling process. PASSIVE_LEVEL, and the mapping belongs
 * to that process: AegisRingUnmap has to run in the same one.
 */
NTSTATUS AegisRingMap(_In_ PFILE_OBJECT owner, _Out_ PAEGIS_RING_INFO info);
void     AegisRingUnmap(_In_ PFILE_OBJECT owner);

/* Hold Irp until a record is committed, or complete it now if one is waiting. */
NTSTATUS AegisRingWait(_Inout_ PIRP Irp);

/* TRUE while a user mapping exists, which is what makes unloading unsafe. */
BOOLEAN AegisRingIsMapped(void);

/* Complete every held IRP, for handle cleanup and for driver unload. */
void AegisRingCancelAllWaiters(void);
