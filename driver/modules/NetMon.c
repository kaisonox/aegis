/*
 * NetMon.c - connection monitor, built as a WFP callout.
 *
 * Registers an inspection callout on four ALE layers - outbound connect and
 * inbound accept, IPv4 and IPv6 - and publishes one AEGIS_NET_EVENT per
 * connection attempt. ALE_AUTH fires once per connection rather than once per
 * packet, which is what makes hooking it affordable.
 *
 * Classify is handed the owning process as a bare PID, so identity is looked up
 * in ProcessTable rather than read from a PEPROCESS.
 *
 * Inspection-only: ALE_AUTH is a terminating layer, so classify could return
 * FWP_ACTION_BLOCK and drop the connection. That is deliberately not done.
 */
#include <ntddk.h>

/* NDIS630 picks the NDIS version fwpsk.h compiles against. Without it ndis.h
 * declares none of the NET_BUFFER_LIST types fwpsk.h goes on to use, and the
 * errors all land inside Microsoft headers. */
#define NDIS630

/* 4201: nameless unions throughout WFP's generated headers.
 * 4324: alignment padding ndis.h reports on its own structures. */
#pragma warning(push)
#pragma warning(disable: 4201 4324)
#include <fwpsk.h>
#include <fwpmk.h>
#pragma warning(pop)

#include "AegisDriverProtocol.h"
#include "EventQueue.h"
#include "ProcessTable.h"
#include "Modules.h"

/* FwpmEngineOpen0 wants an RPC authentication service, and the constant lives
 * in rpcdce.h, a user-mode header. RPC_C_AUTHN_WINNT is 10. */
#define AEGIS_RPC_C_AUTHN_WINNT 10

/* Callout keys: private to this driver, but they have to stay stable, because
 * FwpmCalloutAdd0 and the filter that invokes the callout both name it by key. */
static const GUID g_KeyConnectV4 =
    { 0x7b1d4f20, 0x9c38, 0x4a61, { 0xb4, 0x5e, 0x2d, 0x90, 0xaa, 0x13, 0x77, 0x01 } };
static const GUID g_KeyConnectV6 =
    { 0x7b1d4f20, 0x9c38, 0x4a61, { 0xb4, 0x5e, 0x2d, 0x90, 0xaa, 0x13, 0x77, 0x02 } };
static const GUID g_KeyAcceptV4 =
    { 0x7b1d4f20, 0x9c38, 0x4a61, { 0xb4, 0x5e, 0x2d, 0x90, 0xaa, 0x13, 0x77, 0x03 } };
static const GUID g_KeyAcceptV6 =
    { 0x7b1d4f20, 0x9c38, 0x4a61, { 0xb4, 0x5e, 0x2d, 0x90, 0xaa, 0x13, 0x77, 0x04 } };

/*
 * One row per layer hooked.
 *
 * The field indices are per-layer enums - CONNECT_V4's IP_REMOTE_PORT and
 * RECV_ACCEPT_V4's are different numbers - so carrying them as data is what
 * lets one classify function serve all four layers, finding its row by the
 * layerId it was called with.
 */
typedef struct _AEGIS_NET_LAYER {
    const GUID   *CalloutKey;
    const GUID   *LayerKey;     /* management plane: FWPM_LAYER_*  */
    UINT16        LayerId;      /* what classify sees: FWPS_LAYER_* */
    const wchar_t *Name;
    unsigned char Direction;
    unsigned char Family;
    UINT32        IdxLocalAddr;
    UINT32        IdxLocalPort;
    UINT32        IdxRemoteAddr;
    UINT32        IdxRemotePort;
    UINT32        IdxProtocol;
} AEGIS_NET_LAYER;

static const AEGIS_NET_LAYER g_Layers[] = {
    {
        &g_KeyConnectV4, &FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        FWPS_LAYER_ALE_AUTH_CONNECT_V4, L"Aegis connect v4",
        AegisNetOutbound, 4,
        FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_LOCAL_ADDRESS,
        FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_LOCAL_PORT,
        FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_REMOTE_ADDRESS,
        FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_REMOTE_PORT,
        FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_PROTOCOL,
    },
    {
        &g_KeyConnectV6, &FWPM_LAYER_ALE_AUTH_CONNECT_V6,
        FWPS_LAYER_ALE_AUTH_CONNECT_V6, L"Aegis connect v6",
        AegisNetOutbound, 6,
        FWPS_FIELD_ALE_AUTH_CONNECT_V6_IP_LOCAL_ADDRESS,
        FWPS_FIELD_ALE_AUTH_CONNECT_V6_IP_LOCAL_PORT,
        FWPS_FIELD_ALE_AUTH_CONNECT_V6_IP_REMOTE_ADDRESS,
        FWPS_FIELD_ALE_AUTH_CONNECT_V6_IP_REMOTE_PORT,
        FWPS_FIELD_ALE_AUTH_CONNECT_V6_IP_PROTOCOL,
    },
    {
        &g_KeyAcceptV4, &FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
        FWPS_LAYER_ALE_AUTH_RECV_ACCEPT_V4, L"Aegis accept v4",
        AegisNetInbound, 4,
        FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V4_IP_LOCAL_ADDRESS,
        FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V4_IP_LOCAL_PORT,
        FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V4_IP_REMOTE_ADDRESS,
        FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V4_IP_REMOTE_PORT,
        FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V4_IP_PROTOCOL,
    },
    {
        &g_KeyAcceptV6, &FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
        FWPS_LAYER_ALE_AUTH_RECV_ACCEPT_V6, L"Aegis accept v6",
        AegisNetInbound, 6,
        FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V6_IP_LOCAL_ADDRESS,
        FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V6_IP_LOCAL_PORT,
        FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V6_IP_REMOTE_ADDRESS,
        FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V6_IP_REMOTE_PORT,
        FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V6_IP_PROTOCOL,
    },
};

#define AEGIS_NET_LAYER_COUNT RTL_NUMBER_OF(g_Layers)

static HANDLE  g_Engine = NULL;
static UINT32  g_CalloutIds[AEGIS_NET_LAYER_COUNT];
static BOOLEAN g_Registered[AEGIS_NET_LAYER_COUNT];

/* ---------------------------------------------------------------- helpers -- */

static const AEGIS_NET_LAYER *
AegisFindLayer(UINT16 layerId)
{
    ULONG i;

    for (i = 0; i < AEGIS_NET_LAYER_COUNT; i++) {
        if (g_Layers[i].LayerId == layerId) {
            return &g_Layers[i];
        }
    }
    return NULL;
}

/* Read one fixed value, bounds-checked against what the layer actually sent. */
static const FWP_VALUE0 *
AegisFixedValue(const FWPS_INCOMING_VALUES0 *values, UINT32 index)
{
    if (index >= values->valueCount) {
        return NULL;
    }
    return &values->incomingValue[index].value;
}

/* Copy an address into the event, network byte order either way. IPv4 arrives
 * as a host-order UINT32 and IPv6 as a byte array already in network order;
 * normalizing here keeps the two layers indistinguishable downstream. */
static void
AegisCopyAddress(_Out_writes_(16) unsigned char *dst, const FWP_VALUE0 *value,
                 unsigned char family)
{
    RtlZeroMemory(dst, 16);

    if (value == NULL) {
        return;
    }

    if (family == 4) {
        if (value->type == FWP_UINT32) {
            UINT32 addr = value->uint32;
            dst[0] = (unsigned char)(addr >> 24);
            dst[1] = (unsigned char)(addr >> 16);
            dst[2] = (unsigned char)(addr >> 8);
            dst[3] = (unsigned char)addr;
        }
    } else if (value->type == FWP_BYTE_ARRAY16_TYPE && value->byteArray16 != NULL) {
        RtlCopyMemory(dst, value->byteArray16->byteArray16, 16);
    }
}

static UINT16
AegisUint16(const FWP_VALUE0 *value)
{
    return (value != NULL && value->type == FWP_UINT16) ? value->uint16 : 0;
}

static UINT8
AegisUint8(const FWP_VALUE0 *value)
{
    return (value != NULL && value->type == FWP_UINT8) ? value->uint8 : 0;
}

/* -------------------------------------------------------------- callbacks -- */

static void NTAPI
AegisClassify(_In_ const FWPS_INCOMING_VALUES0 *inFixedValues,
              _In_ const FWPS_INCOMING_METADATA_VALUES0 *inMetaValues,
              _Inout_opt_ void *layerData,
              _In_opt_ const void *classifyContext,
              _In_ const FWPS_FILTER2 *filter,
              _In_ UINT64 flowContext,
              _Inout_ FWPS_CLASSIFY_OUT0 *classifyOut)
{
    AEGIS_NET_EVENT ev;
    const AEGIS_NET_LAYER *layer;
    unsigned long pid = 0;

    UNREFERENCED_PARAMETER(layerData);
    UNREFERENCED_PARAMETER(classifyContext);
    UNREFERENCED_PARAMETER(filter);
    UNREFERENCED_PARAMETER(flowContext);

    /* An inspection callout decides nothing: say so explicitly rather than
     * leave whatever the engine passed in. */
    classifyOut->actionType = FWP_ACTION_CONTINUE;

    layer = AegisFindLayer(inFixedValues->layerId);
    if (layer == NULL) {
        return;
    }

    RtlZeroMemory(&ev, sizeof(ev));
    ev.Direction = layer->Direction;
    ev.Family    = layer->Family;

    /* Metadata is optional at every layer: checking is the contract, not habit. */
    if (FWPS_IS_METADATA_FIELD_PRESENT(inMetaValues, FWPS_METADATA_FIELD_PROCESS_ID)) {
        pid = (unsigned long)inMetaValues->processId;
    }
    ev.KeyResolved = AegisProcessTableLookup(pid, &ev.Process) ? 1 : 0;

    ev.Protocol   = AegisUint8(AegisFixedValue(inFixedValues, layer->IdxProtocol));
    ev.LocalPort  = AegisUint16(AegisFixedValue(inFixedValues, layer->IdxLocalPort));
    ev.RemotePort = AegisUint16(AegisFixedValue(inFixedValues, layer->IdxRemotePort));

    AegisCopyAddress(ev.LocalAddress,
                     AegisFixedValue(inFixedValues, layer->IdxLocalAddr), ev.Family);
    AegisCopyAddress(ev.RemoteAddress,
                     AegisFixedValue(inFixedValues, layer->IdxRemoteAddr), ev.Family);

    AegisPublish(AegisEvtNetConn, &ev, sizeof(ev));
}

/* Called when a filter referencing the callout is added or removed. Nothing to
 * do here, but the entry point is not optional. */
static NTSTATUS NTAPI
AegisNetNotify(_In_ FWPS_CALLOUT_NOTIFY_TYPE notifyType,
               _In_ const GUID *filterKey,
               _Inout_ FWPS_FILTER2 *filter)
{
    UNREFERENCED_PARAMETER(notifyType);
    UNREFERENCED_PARAMETER(filterKey);
    UNREFERENCED_PARAMETER(filter);

    return STATUS_SUCCESS;
}

/* ------------------------------------------------------------- lifecycle -- */

/*
 * Register the callouts with the filter engine's kernel side.
 *
 * FwpsCalloutRegister2 associates a callout with a device object, so the device
 * has to exist by now. Nothing classifies yet: that needs a filter, which
 * NetMonStart adds.
 */
NTSTATUS
NetMonRegister(PDEVICE_OBJECT DeviceObject)
{
    ULONG i;

    for (i = 0; i < AEGIS_NET_LAYER_COUNT; i++) {
        FWPS_CALLOUT2 callout;
        NTSTATUS status;

        RtlZeroMemory(&callout, sizeof(callout));
        callout.calloutKey = *g_Layers[i].CalloutKey;
        callout.classifyFn = AegisClassify;
        callout.notifyFn   = AegisNetNotify;

        status = FwpsCalloutRegister2(DeviceObject, &callout, &g_CalloutIds[i]);
        if (!NT_SUCCESS(status)) {
            DbgPrint("[AegisMon] FwpsCalloutRegister2(%ws) failed 0x%08X\n",
                     g_Layers[i].Name, status);
            return status;
        }
        g_Registered[i] = TRUE;
    }

    return STATUS_SUCCESS;
}

/*
 * Add the management-plane objects that make the callouts fire.
 *
 * FWPM_SESSION_FLAG_DYNAMIC ties every object added through the session to the
 * handle's lifetime, so closing the engine removes the callouts and filters.
 * Without it, a failed cleanup leaves filters in the engine with nothing left
 * to service them.
 */
NTSTATUS
NetMonStart(void)
{
    FWPM_SESSION0 session;
    NTSTATUS status;
    ULONG i;

    RtlZeroMemory(&session, sizeof(session));
    session.flags = FWPM_SESSION_FLAG_DYNAMIC;

    status = FwpmEngineOpen0(NULL, AEGIS_RPC_C_AUTHN_WINNT, NULL, &session, &g_Engine);
    if (!NT_SUCCESS(status)) {
        DbgPrint("[AegisMon] FwpmEngineOpen0 failed 0x%08X\n", status);
        g_Engine = NULL;
        return status;
    }

    for (i = 0; i < AEGIS_NET_LAYER_COUNT; i++) {
        FWPM_CALLOUT0 callout;
        FWPM_FILTER0 fltr;

        RtlZeroMemory(&callout, sizeof(callout));
        callout.calloutKey             = *g_Layers[i].CalloutKey;
        callout.displayData.name       = (wchar_t *)g_Layers[i].Name;
        callout.applicableLayer        = *g_Layers[i].LayerKey;

        status = FwpmCalloutAdd0(g_Engine, &callout, NULL, NULL);
        if (!NT_SUCCESS(status)) {
            DbgPrint("[AegisMon] FwpmCalloutAdd0(%ws) failed 0x%08X\n",
                     g_Layers[i].Name, status);
            return status;
        }

        /* A filter with no conditions matches every connection at the layer,
         * which is what a monitor wants. weight stays FWP_EMPTY: the engine
         * picks one, and an inspection filter does not compete with anything. */
        RtlZeroMemory(&fltr, sizeof(fltr));
        fltr.displayData.name    = (wchar_t *)g_Layers[i].Name;
        fltr.layerKey            = *g_Layers[i].LayerKey;
        fltr.subLayerKey         = FWPM_SUBLAYER_UNIVERSAL;
        fltr.action.type         = FWP_ACTION_CALLOUT_INSPECTION;
        fltr.action.calloutKey   = *g_Layers[i].CalloutKey;

        status = FwpmFilterAdd0(g_Engine, &fltr, NULL, NULL);
        if (!NT_SUCCESS(status)) {
            DbgPrint("[AegisMon] FwpmFilterAdd0(%ws) failed 0x%08X\n",
                     g_Layers[i].Name, status);
            return status;
        }
    }

    return STATUS_SUCCESS;
}

void
NetMonStop(void)
{
    ULONG i;

    /* Closing the dynamic session removes the filters first, so by the time the
     * callouts are unregistered nothing can still be calling them. */
    if (g_Engine != NULL) {
        FwpmEngineClose0(g_Engine);
        g_Engine = NULL;
    }

    for (i = 0; i < AEGIS_NET_LAYER_COUNT; i++) {
        if (g_Registered[i]) {
            FwpsCalloutUnregisterById0(g_CalloutIds[i]);
            g_Registered[i] = FALSE;
        }
    }
}
