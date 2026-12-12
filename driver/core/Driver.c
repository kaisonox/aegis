/*
 * Driver.c - AegisMon.sys entry point and orchestration.
 *
 * Owns the device/symlink and IOCTL dispatch, initializes the event queue, and
 * starts/stops the monitor modules. Telemetry capture lives in driver/modules/*.
 *
 * This driver is also a file system minifilter and a WFP callout, so DriverEntry
 * interleaves with both: the filter registers before the device exists and the
 * callouts after it, and neither starts classifying until everything they touch
 * is built. Teardown is AegisUnloadAll, not DriverUnload.
 */
#include <ntddk.h>
#include <wdmsec.h>
#include "AegisDriverProtocol.h"
#include "EventRing.h"
#include "ProcessTable.h"
#include "Modules.h"

static PDEVICE_OBJECT g_DeviceObject = NULL;

static UNICODE_STRING g_DeviceName = RTL_CONSTANT_STRING(AEGIS_DEVICE_NAME);
static UNICODE_STRING g_SymLink    = RTL_CONSTANT_STRING(AEGIS_SYMLINK_NAME);

/* Private setup-class GUID used only to associate the device with its security
 * policy. Do not reuse a system-defined device-class GUID here. */
static const GUID g_DeviceClassGuid = {
    0x4b4cc1a7, 0x6d5d, 0x4e62, { 0x9c, 0x3f, 0x42, 0xc7, 0xc3, 0xa8, 0x25, 0x6e }
};

DRIVER_INITIALIZE DriverEntry;
static DRIVER_DISPATCH AegisCreateClose;
static DRIVER_DISPATCH AegisCleanup;
static DRIVER_DISPATCH AegisDeviceControl;

static void AegisDeleteChannel(void);

_Use_decl_annotations_
static NTSTATUS
AegisCreateClose(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    UNREFERENCED_PARAMETER(DeviceObject);
    /* One handler for both IRP_MJ_CREATE and IRP_MJ_CLOSE. We keep no per-handle
     * state, so the correct minimum is to complete the IRP successfully. */
    Irp->IoStatus.Status = STATUS_SUCCESS;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

/*
 * IRP_MJ_CLEANUP: the last handle reference is going away, and it arrives in the
 * process holding it - which is where the ring mapping has to be released, and
 * the only place a held IRP can still be completed.
 */
_Use_decl_annotations_
static NTSTATUS
AegisCleanup(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    UNREFERENCED_PARAMETER(DeviceObject);

    AegisRingCancelAllWaiters();
    AegisRingUnmap(IoGetCurrentIrpStackLocation(Irp)->FileObject);

    Irp->IoStatus.Status = STATUS_SUCCESS;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

_Use_decl_annotations_
static NTSTATUS
AegisDeviceControl(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(Irp);
    NTSTATUS status = STATUS_INVALID_DEVICE_REQUEST;
    ULONG_PTR info = 0;
    ULONG outLen = stack->Parameters.DeviceIoControl.OutputBufferLength;

    UNREFERENCED_PARAMETER(DeviceObject);

    switch (stack->Parameters.DeviceIoControl.IoControlCode) {
    case IOCTL_AEGIS_MAP_RING:
        if (outLen < sizeof(AEGIS_RING_INFO)) {
            status = STATUS_BUFFER_TOO_SMALL;
        } else {
            status = AegisRingMap(stack->FileObject,
                                  (PAEGIS_RING_INFO)Irp->AssociatedIrp.SystemBuffer);
            info = NT_SUCCESS(status) ? sizeof(AEGIS_RING_INFO) : 0;
        }
        break;

    case IOCTL_AEGIS_WAIT_EVENTS:
        status = AegisRingWait(Irp);
        if (status == STATUS_PENDING) {
            /* The IRP belongs to the ring now: the next commit, a cancel, or
             * cleanup will complete it. Returning without touching it further
             * is the whole point of having marked it pending. */
            return STATUS_PENDING;
        }
        break;

    case IOCTL_AEGIS_GET_VERSION:
        /* Payload layouts change as event sources are added. An agent built
         * against a different contract would still parse a stream - wrongly -
         * so it asks first and refuses rather than misreads. */
        if (outLen < sizeof(AEGIS_VERSION_INFO)) {
            status = STATUS_BUFFER_TOO_SMALL;
        } else {
            PAEGIS_VERSION_INFO ver = (PAEGIS_VERSION_INFO)Irp->AssociatedIrp.SystemBuffer;
            ver->Protocol     = AEGIS_PROTOCOL_VERSION;
            ver->LargestEvent = (ULONG)AEGIS_MAX_EVENT_SIZE;
            info = sizeof(*ver);
            status = STATUS_SUCCESS;
        }
        break;

    default:
        break;
    }

    Irp->IoStatus.Status = status;
    Irp->IoStatus.Information = info;   /* byte count copied back to user mode */
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return status;
}

static void
AegisDeleteChannel(void)
{
    IoDeleteSymbolicLink(&g_SymLink);
    if (g_DeviceObject != NULL) {
        IoDeleteDevice(g_DeviceObject);
        g_DeviceObject = NULL;
    }
}

/*
 * The driver's one teardown path, called from FileMon's filter unload callback
 * because FltRegisterFilter owns DriverUnload.
 *
 * Reverse order of DriverEntry: stop producing, close the channel, then free
 * what the producers were writing into. FileMonStop drains in-flight filter
 * callbacks before it returns, which is what makes the last step safe.
 */
void
AegisUnloadAll(void)
{
    ImageMonStop();
    ThreadMonStop();
    ProcessMonStop();
    NetMonStop();
    FileMonStop();

    AegisDeleteChannel();

    AegisRingTeardown();
    AegisProcessTableReset();
    DbgPrint("[AegisMon] unloaded\n");
}

_Use_decl_annotations_
NTSTATUS
DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath)
{
    NTSTATUS status;

    UNREFERENCED_PARAMETER(RegistryPath);

    status = AegisRingInit();
    if (!NT_SUCCESS(status)) {
        DbgPrint("[AegisMon] event ring allocation failed 0x%08X\n", status);
        return status;
    }
    AegisProcessTableInit();

    /* Registered before the device exists: FltMgr validates the registration
     * and reads our altitude from the registry here, so a bad install fails
     * while there is still nothing to unwind. No callbacks arrive until
     * FltStartFiltering below. */
    status = FileMonRegister(DriverObject);
    if (!NT_SUCCESS(status)) {
        AegisRingTeardown();
        return status;
    }

    status = IoCreateDeviceSecure(DriverObject, 0, &g_DeviceName,
                                  FILE_DEVICE_UNKNOWN, FILE_DEVICE_SECURE_OPEN,
                                  FALSE, &SDDL_DEVOBJ_SYS_ALL_ADM_ALL,
                                  &g_DeviceClassGuid,
                                  &g_DeviceObject);
    if (!NT_SUCCESS(status)) {
        DbgPrint("[AegisMon] IoCreateDeviceSecure failed 0x%08X\n", status);
        FileMonStop();
        AegisRingTeardown();
        return status;
    }

    status = IoCreateSymbolicLink(&g_SymLink, &g_DeviceName);
    if (!NT_SUCCESS(status)) {
        /* Unwind what we built so a failed load leaves nothing behind. */
        DbgPrint("[AegisMon] IoCreateSymbolicLink failed 0x%08X\n", status);
        IoDeleteDevice(g_DeviceObject);
        g_DeviceObject = NULL;
        FileMonStop();
        AegisRingTeardown();
        return status;
    }

    /* The callouts attach to the device object, so this is the earliest they can
     * be registered. Still no classification: that needs NetMonStart. */
    status = NetMonRegister(g_DeviceObject);
    if (!NT_SUCCESS(status)) {
        FileMonStop();
        AegisDeleteChannel();
        AegisRingTeardown();
        return status;
    }

    /* The dispatch table is just function pointers indexed by IRP major code.
     * Still ours after FltRegisterFilter: a minifilter never receives these. */
    DriverObject->MajorFunction[IRP_MJ_CREATE]         = AegisCreateClose;
    DriverObject->MajorFunction[IRP_MJ_CLOSE]          = AegisCreateClose;
    DriverObject->MajorFunction[IRP_MJ_CLEANUP]        = AegisCleanup;
    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = AegisDeviceControl;

    /* No DriverUnload. FltMgr owns this driver's unload path now; teardown
     * reaches AegisUnloadAll through FileMon's filter unload callback. */

    /* Start monitor modules. Each new source is one Start call here and its
     * matching Stop in AegisUnloadAll; the queue and IOCTL underneath never
     * change. */
    status = ProcessMonStart();
    if (NT_SUCCESS(status)) { status = ThreadMonStart(); }
    if (NT_SUCCESS(status)) { status = ImageMonStart(); }

    /* After ProcessMon on purpose: that is what fills the process table. */
    if (NT_SUCCESS(status)) { status = NetMonStart(); }

    /* Last: everything a file callback touches now exists. */
    if (NT_SUCCESS(status)) { status = FileMonStartFiltering(); }

    if (!NT_SUCCESS(status)) {
        /* Each Stop is a no-op unless that module registered, so unwinding all
         * of them is safe regardless of which one failed. */
        ImageMonStop();
        ThreadMonStop();
        ProcessMonStop();
        NetMonStop();
        FileMonStop();
        AegisDeleteChannel();
        AegisRingTeardown();
        return status;
    }

    DbgPrint("[AegisMon] loaded; monitoring process, thread, image, file, and network activity\n");
    return STATUS_SUCCESS;
}
