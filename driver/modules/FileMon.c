/*
 * FileMon.c - file activity monitor, built as a file system minifilter.
 *
 * Registers three callbacks and publishes one AEGIS_FILE_EVENT per operation
 * that changed the file system: created, overwritten, first write on a handle,
 * renamed, deleted. Opens are filtered out in post-create by disposition.
 *
 * Minifilter specifics that shape the code below: FltMgr owns the driver's
 * unload path once FltRegisterFilter succeeds, so teardown hangs off
 * FileMonUnload; and these callbacks can run above PASSIVE_LEVEL, while the
 * name query and the context calls are _IRQL_requires_max_(APC_LEVEL), so each
 * one checks the IRQL before using them.
 */

/* fltKernel.h must precede anything that pulls in ntddk.h: it brings ntifs.h,
 * and ntddk.h stands down when _NTIFS_ is already defined. */
/* C4324: fltKernel.h declares alignment-specified structures MSVC then reports
 * as padded. Silenced across the include only. */
#pragma warning(push)
#pragma warning(disable: 4324)
#include <fltKernel.h>
#pragma warning(pop)

#include "AegisDriverProtocol.h"
#include "EventRing.h"
#include "ProcessTable.h"
#include "ProcessKey.h"
#include "Modules.h"

#define AEGIS_FLT_TAG 'FsgA'   /* 'AgsF' in pool tracking */

static PFLT_FILTER g_Filter = NULL;

/*
 * Per-handle "already reported a write" flag. A stream handle context lives as
 * long as the FILE_OBJECT, which is the lifetime dedup wants, so a file copy
 * costs one event instead of ten thousand - at the price of reporting that a
 * write happened rather than every byte range.
 */
typedef struct _AEGIS_WRITE_CTX {
    LONG Reported;
} AEGIS_WRITE_CTX, *PAEGIS_WRITE_CTX;

static const FLT_CONTEXT_REGISTRATION g_Contexts[] = {
    {
        .ContextType = FLT_STREAMHANDLE_CONTEXT,
        .Size        = sizeof(AEGIS_WRITE_CTX),
        .PoolTag     = AEGIS_FLT_TAG,
    },
    { .ContextType = FLT_CONTEXT_END }
};

/* ---------------------------------------------------------------- helpers -- */

/* Copy a UNICODE_STRING into one of the event's fixed WCHAR arrays, flagging
 * truncation so the server never mistakes a cut path for a short one. */
static void
AegisCopyPath(_In_ const UNICODE_STRING *src, _Out_writes_(AEGIS_MAX_PATH) wchar_t *dst,
              _Out_ unsigned short *outLen, _Out_ unsigned char *exact)
{
    USHORT chars;

    *outLen = 0;
    *exact = 0;
    dst[0] = L'\0';

    if (src == NULL || src->Buffer == NULL || src->Length == 0) {
        return;
    }

    chars = src->Length / sizeof(WCHAR);
    *exact = 1;
    if (chars > AEGIS_MAX_PATH - 1) {
        chars = AEGIS_MAX_PATH - 1;
        *exact = 0;
    }

    RtlCopyMemory(dst, src->Buffer, chars * sizeof(WCHAR));
    dst[chars] = L'\0';
    *outLen = chars;
}

/* Fill in who issued this I/O. Takes the two fields rather than the event, so
 * it says nothing about which event source is asking. FltGetRequestorProcess
 * names the requesting process, which for a cached write flushed later would be
 * System - the paging I/O skip in AegisPreWrite is what keeps those out. */
static void
AegisFillRequestor(_In_ PFLT_CALLBACK_DATA Data, _Out_ PAEGIS_PROCESS_KEY key,
                   _Out_ unsigned long *threadId)
{
    PEPROCESS proc = FltGetRequestorProcess(Data);

    *threadId = (unsigned long)(ULONG_PTR)PsGetCurrentThreadId();

    if (proc != NULL) {
        AegisSetProcessKey(key, proc);
        /* Record the instance while a PEPROCESS is in hand, so a PID seen
         * without one elsewhere can still be resolved. */
        AegisProcessTableInsert(key);
    } else {
        /* No requestor to name: fall back to the current process and leave
         * StartKey zero rather than attach a key that may not belong to it. */
        key->ProcessId = (unsigned long)(ULONG_PTR)PsGetCurrentProcessId();
        key->Reserved  = 0;
        key->StartKey  = 0;
    }
}

/*
 * Query the file's name. FLT_FILE_NAME_QUERY_DEFAULT lets FltMgr answer from
 * its cache and only reach the file system when it must; the caller has
 * already checked the IRQL.
 *
 * The format is the caller's choice because it matters. NORMALIZED is the name
 * we want, but producing it can mean asking the file system - and on the rename
 * path the file system already holds the resources that query needs, so
 * AegisPreSetInfo passes FLT_FILE_NAME_OPENED instead.
 */
static NTSTATUS
AegisQueryPath(_In_ PFLT_CALLBACK_DATA Data, _Inout_ PAEGIS_FILE_EVENT ev,
               _In_ FLT_FILE_NAME_OPTIONS format)
{
    PFLT_FILE_NAME_INFORMATION nameInfo = NULL;
    NTSTATUS status;

    status = FltGetFileNameInformation(Data, format | FLT_FILE_NAME_QUERY_DEFAULT,
                                       &nameInfo);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    AegisCopyPath(&nameInfo->Name, ev->Path, &ev->PathLength, &ev->PathExact);
    FltReleaseFileNameInformation(nameInfo);
    return STATUS_SUCCESS;
}

/* -------------------------------------------------------------- callbacks -- */

/*
 * Post-create: keep only the creates that changed the file system.
 *
 * IoStatus.Information says what the create actually did, and three of its
 * values mean a change. Testing one ULONG_PTR is what makes the loudest
 * operation on the machine affordable to hook.
 */
static FLT_POSTOP_CALLBACK_STATUS
AegisPostCreate(_Inout_ PFLT_CALLBACK_DATA Data, _In_ PCFLT_RELATED_OBJECTS FltObjects,
                _In_opt_ PVOID CompletionContext, _In_ FLT_POST_OPERATION_FLAGS Flags)
{
    AEGIS_FILE_EVENT ev;
    unsigned char action;

    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(CompletionContext);

    if (FlagOn(Flags, FLTFL_POST_OPERATION_DRAINING)) {
        return FLT_POSTOP_FINISHED_PROCESSING;
    }
    if (!NT_SUCCESS(Data->IoStatus.Status)) {
        return FLT_POSTOP_FINISHED_PROCESSING;
    }

    switch (Data->IoStatus.Information) {
    case FILE_CREATED:
        action = AegisFileCreated;
        break;
    case FILE_OVERWRITTEN:
    case FILE_SUPERSEDED:
        action = AegisFileOverwritten;
        break;
    default:
        /* FILE_OPENED and friends: nothing changed on disk. */
        return FLT_POSTOP_FINISHED_PROCESSING;
    }

    /* An IRP-based create is not delivered above APC_LEVEL in practice, but the
     * ceiling is the contract, so check it rather than assume it. */
    if (KeGetCurrentIrql() > APC_LEVEL) {
        return FLT_POSTOP_FINISHED_PROCESSING;
    }

    RtlZeroMemory(&ev, sizeof(ev));
    ev.Action = action;
    AegisFillRequestor(Data, &ev.Process, &ev.ThreadId);

    if (!NT_SUCCESS(AegisQueryPath(Data, &ev, FLT_FILE_NAME_NORMALIZED))) {
        /* A file event with no file name teaches nothing: drop it rather than
         * publish a blank path. */
        return FLT_POSTOP_FINISHED_PROCESSING;
    }

    /* A new directory arrives here as a creation too, which is wanted. */
    AegisPublish(AegisEvtFileOp, &ev, sizeof(ev));
    return FLT_POSTOP_FINISHED_PROCESSING;
}

/*
 * Pre-write: report the first real write on each handle.
 */
static FLT_PREOP_CALLBACK_STATUS
AegisPreWrite(_Inout_ PFLT_CALLBACK_DATA Data, _In_ PCFLT_RELATED_OBJECTS FltObjects,
              _Flt_CompletionContext_Outptr_ PVOID *CompletionContext)
{
    AEGIS_FILE_EVENT ev;
    PAEGIS_WRITE_CTX ctx = NULL;
    PFLT_CONTEXT existing = NULL;
    NTSTATUS status;

    UNREFERENCED_PARAMETER(CompletionContext);

    /* Paging I/O is the cache manager or the modified page writer flushing
     * pages dirtied earlier, not the application writing: wrong requestor,
     * wrong timing, and asking the file system for a name underneath its own
     * flush deadlocks. */
    if (FlagOn(Data->Iopb->IrpFlags, IRP_PAGING_IO | IRP_SYNCHRONOUS_PAGING_IO)) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    /* Both the name query and the context calls below are APC_LEVEL-max. */
    if (KeGetCurrentIrql() > APC_LEVEL) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    if (FltSupportsStreamHandleContexts(FltObjects->FileObject)) {
        status = FltGetStreamHandleContext(FltObjects->Instance, FltObjects->FileObject,
                                           &existing);
        if (NT_SUCCESS(status)) {
            /* Already reported a write on this handle; stay quiet. */
            FltReleaseContext(existing);
            return FLT_PREOP_SUCCESS_NO_CALLBACK;
        }

        status = FltAllocateContext(g_Filter, FLT_STREAMHANDLE_CONTEXT,
                                     sizeof(AEGIS_WRITE_CTX), NonPagedPool,
                                     (PFLT_CONTEXT *)&ctx);
        if (NT_SUCCESS(status)) {
            ctx->Reported = 1;
            status = FltSetStreamHandleContext(FltObjects->Instance, FltObjects->FileObject,
                                                FLT_SET_CONTEXT_KEEP_IF_EXISTS,
                                                (PFLT_CONTEXT)ctx, NULL);
            FltReleaseContext((PFLT_CONTEXT)ctx);
            if (status == STATUS_FLT_CONTEXT_ALREADY_DEFINED) {
                /* Another thread on the same handle got there first and has
                 * already published; one event per handle still holds. */
                return FLT_PREOP_SUCCESS_NO_CALLBACK;
            }
        }
        /* Allocation or set failed: fall through and report. Noisy is a better
         * failure than blind. */
    }
    /* No dedup on file systems without stream handle contexts; local NTFS has
     * them. */

    RtlZeroMemory(&ev, sizeof(ev));
    ev.Action = AegisFileWritten;
    /* Kept signed: -1 is the "append / current file pointer" sentinel, not a
     * position, and flattening it to unsigned loses that. */
    ev.Offset = Data->Iopb->Parameters.Write.ByteOffset.QuadPart;
    ev.Length = Data->Iopb->Parameters.Write.Length;
    AegisFillRequestor(Data, &ev.Process, &ev.ThreadId);

    if (!NT_SUCCESS(AegisQueryPath(Data, &ev, FLT_FILE_NAME_NORMALIZED))) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    /* Offset and Length describe this first write only, not the whole file. */
    AegisPublish(AegisEvtFileOp, &ev, sizeof(ev));
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

/*
 * Pre-set-information: renames, deletes and explicit length changes, reported as
 * requested rather than confirmed. The source name has to be read here - by
 * post-op the rename has happened and the file object answers with its new name
 * - and an attempted delete is worth seeing either way. Confirming would mean a
 * post-op pass with the names carried forward in a completion context.
 */
static FLT_PREOP_CALLBACK_STATUS
AegisPreSetInfo(_Inout_ PFLT_CALLBACK_DATA Data, _In_ PCFLT_RELATED_OBJECTS FltObjects,
                _Flt_CompletionContext_Outptr_ PVOID *CompletionContext)
{
    AEGIS_FILE_EVENT ev;
    unsigned char action;
    UNICODE_STRING target;
    BOOLEAN haveTarget = FALSE;
    unsigned __int64 newSize = 0;
    PVOID info = Data->Iopb->Parameters.SetFileInformation.InfoBuffer;
    FILE_INFORMATION_CLASS infoClass =
        Data->Iopb->Parameters.SetFileInformation.FileInformationClass;

    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(CompletionContext);

    RtlZeroMemory(&target, sizeof(target));

    /* IRP_MJ_SET_INFORMATION is always buffered by the I/O manager, so
     * InfoBuffer is system memory and safe to read directly. */
    if (info == NULL) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    switch (infoClass) {
    case FileRenameInformation:
    case FileRenameInformationEx: {
        PFILE_RENAME_INFORMATION rename = (PFILE_RENAME_INFORMATION)info;
        ULONG bytes = rename->FileNameLength;

        action = AegisFileRenamed;
        if (bytes > 0) {
            target.Buffer = rename->FileName;
            target.Length = (USHORT)min(bytes, (ULONG)(AEGIS_MAX_PATH - 1) * sizeof(WCHAR));
            target.MaximumLength = target.Length;
            haveTarget = TRUE;
        }
        break;
    }
    case FileDispositionInformation: {
        PFILE_DISPOSITION_INFORMATION disp = (PFILE_DISPOSITION_INFORMATION)info;
        if (!disp->DeleteFile) {
            return FLT_PREOP_SUCCESS_NO_CALLBACK;   /* a delete being cancelled */
        }
        action = AegisFileDeleted;
        break;
    }
    case FileDispositionInformationEx: {
        PFILE_DISPOSITION_INFORMATION_EX disp = (PFILE_DISPOSITION_INFORMATION_EX)info;
        if (!FlagOn(disp->Flags, FILE_DISPOSITION_DELETE)) {
            return FLT_PREOP_SUCCESS_NO_CALLBACK;
        }
        action = AegisFileDeleted;
        break;
    }
    case FileEndOfFileInformation:
    case FileAllocationInformation:
        /* Both classes can arrive for one resize - a single SetLength call sets
         * the allocation and then the end of file - so one of them is reported
         * twice. Kept anyway: missing a file being emptied is the worse error.
         *
         * AdvanceOnly means the cache manager is moving the end of a file it is
         * flushing, not a caller resizing one. */
        if (Data->Iopb->Parameters.SetFileInformation.AdvanceOnly) {
            return FLT_PREOP_SUCCESS_NO_CALLBACK;
        }
        action = AegisFileTruncated;
        newSize = (infoClass == FileEndOfFileInformation)
            ? (unsigned __int64)((PFILE_END_OF_FILE_INFORMATION)info)->EndOfFile.QuadPart
            : (unsigned __int64)((PFILE_ALLOCATION_INFORMATION)info)->AllocationSize.QuadPart;
        break;

    default:
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    if (KeGetCurrentIrql() > APC_LEVEL) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    RtlZeroMemory(&ev, sizeof(ev));
    ev.Action = action;
    ev.Length = newSize;
    AegisFillRequestor(Data, &ev.Process, &ev.ThreadId);

    if (!NT_SUCCESS(AegisQueryPath(Data, &ev, FLT_FILE_NAME_OPENED))) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    if (haveTarget) {
        AegisCopyPath(&target, ev.Target, &ev.TargetLength, &ev.TargetExact);
        /* A rename with RootDirectory set names the destination relative to an
         * open handle, so what was captured is a leaf, not a full path. */
        if (((PFILE_RENAME_INFORMATION)info)->RootDirectory != NULL) {
            ev.TargetExact = 0;
        }
    }

    AegisPublish(AegisEvtFileOp, &ev, sizeof(ev));
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

static const FLT_OPERATION_REGISTRATION g_Callbacks[] = {
    { .MajorFunction = IRP_MJ_CREATE,          .PostOperation = AegisPostCreate  },
    { .MajorFunction = IRP_MJ_WRITE,           .PreOperation  = AegisPreWrite    },
    { .MajorFunction = IRP_MJ_SET_INFORMATION, .PreOperation  = AegisPreSetInfo  },
    { .MajorFunction = IRP_MJ_OPERATION_END }
};

/* ------------------------------------------------------------- lifecycle -- */

/*
 * Called by FltMgr on `fltmc unload` or when the service is stopped. Returning
 * an error refuses a non-mandatory unload. FltRegisterFilter owns the driver's
 * unload path, so this is where the whole driver is torn down.
 */
static NTSTATUS
FileMonUnload(FLT_FILTER_UNLOAD_FLAGS Flags)
{
    /* Refuse while the event ring is mapped: unloading frees memory a user
     * process still has mapped, and only that process can release it. A
     * mandatory unload cannot be refused, so this is as far as it goes. */
    if (!FlagOn(Flags, FLTFL_FILTER_UNLOAD_MANDATORY) && AegisRingIsMapped()) {
        DbgPrint("[AegisMon] unload refused: ring still mapped, stop the agent first\n");
        return STATUS_FLT_DO_NOT_DETACH;
    }

    AegisUnloadAll();
    return STATUS_SUCCESS;
}

static const FLT_REGISTRATION g_Registration = {
    .Size                  = sizeof(FLT_REGISTRATION),
    .Version               = FLT_REGISTRATION_VERSION,
    .Flags                 = 0,
    .ContextRegistration   = g_Contexts,
    .OperationRegistration = g_Callbacks,
    .FilterUnloadCallback  = FileMonUnload,
    /* Instance setup/teardown callbacks stay NULL: attach to every volume
     * FltMgr offers, and never allow a manual detach. */
};

NTSTATUS
FileMonRegister(PDRIVER_OBJECT DriverObject)
{
    NTSTATUS status = FltRegisterFilter(DriverObject, &g_Registration, &g_Filter);

    if (!NT_SUCCESS(status)) {
        g_Filter = NULL;
        DbgPrint("[AegisMon] FltRegisterFilter failed 0x%08X\n", status);
        if (status == STATUS_OBJECT_NAME_NOT_FOUND) {
            /* FltMgr reads the altitude out of the registry here, so the usual
             * cause is a service created without an Instances key. */
            DbgPrint("[AegisMon] no Parameters\\Instances key - run install.ps1\n");
        }
    }
    return status;
}

/*
 * Separate from registration, and called last in DriverEntry: from the moment
 * it returns, callbacks can arrive on any CPU, so everything they touch has to
 * already exist.
 */
NTSTATUS
FileMonStartFiltering(void)
{
    if (g_Filter == NULL) {
        return STATUS_INVALID_DEVICE_STATE;
    }
    return FltStartFiltering(g_Filter);
}

void
FileMonStop(void)
{
    if (g_Filter != NULL) {
        /* Detaches every instance and drains in-flight callbacks before
         * returning, which is what makes freeing the queue afterwards safe. */
        FltUnregisterFilter(g_Filter);
        g_Filter = NULL;
    }
}
