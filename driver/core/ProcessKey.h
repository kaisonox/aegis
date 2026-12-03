/*
 * ProcessKey.h - fill an AEGIS_PROCESS_KEY from a PEPROCESS.
 *
 * Every event source that can name a process instance fills the same pair, so
 * it is written once here rather than per module. PsGetProcessStartKey is
 * callable up to DISPATCH_LEVEL, which is why this is usable from a callback
 * that cannot block.
 *
 * Include after <ntddk.h> or <fltKernel.h>.
 */
#pragma once
#include "AegisDriverProtocol.h"

static void
AegisSetProcessKey(_Out_ PAEGIS_PROCESS_KEY key, _In_ PEPROCESS process)
{
    key->ProcessId = (unsigned long)(ULONG_PTR)PsGetProcessId(process);
    key->Reserved  = 0;
    key->StartKey  = PsGetProcessStartKey(process);
}
