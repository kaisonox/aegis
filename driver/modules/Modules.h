/*
 * Modules.h - registry of monitor modules.
 *
 * Each module exposes a Start/Stop pair. DriverEntry starts them, teardown
 * stops them. Adding a module (registry/network/...) = a new .c with a
 * Start/Stop pair declared here and one Start call in Driver.c.
 *
 * FileMon splits its start in two: a minifilter has to be registered before
 * the driver finishes setting itself up, but must not begin filtering until
 * everything its callbacks touch is ready.
 */
#pragma once
#include <ntddk.h>

NTSTATUS ProcessMonStart(void);
void     ProcessMonStop(void);

NTSTATUS ThreadMonStart(void);
void     ThreadMonStop(void);

NTSTATUS ImageMonStart(void);
void     ImageMonStop(void);

NTSTATUS FileMonRegister(PDRIVER_OBJECT DriverObject);
NTSTATUS FileMonStartFiltering(void);
void     FileMonStop(void);

/* Implemented in Driver.c, called by FileMon's unload callback: registering a
 * minifilter hands DriverUnload to FltMgr, so teardown reaches the driver
 * through the filter instead. */
void AegisUnloadAll(void);
