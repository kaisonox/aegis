# Aegis

A Windows kernel-mode EDR (Endpoint Detection & Response), built incrementally.
It starts as the smallest thing that matters: a kernel driver and a user-mode
agent that can **talk to each other**, then grows real eyes. The driver watches
process, thread, image-load, and file activity from the kernel, queues each
event, and the agent pulls a packed event stream over an IOCTL and prints it.

Process was the first source; thread and image-load slotted in behind the same
queue and wire contract without touching the transport. File activity could
not: it arrives through a **minifilter** — a different driver model, with the
unload path owned by the Filter Manager and callbacks that run above
`PASSIVE_LEVEL`. Network is next.

> ⚠️ **For test/educational use.** Aegis loads a test-signed kernel
> driver. Run it only on a machine with test signing enabled that you are willing
> to break — kernel bugs bluescreen the box.

## Components

| Name | Kind | Output | Role |
|------|------|--------|------|
| **AegisMon** | kernel driver + minifilter | `AegisMon.sys` | Watches process/thread/image/file events, queues them, answers the IOCTL |
| **AegisAgent** | user-mode agent | `AegisAgent.exe` | Checks the protocol version, pulls the event stream and prints it |

## Layout

```
common/    AegisDriverProtocol.h  kernel⇄agent contract (event header + payloads)
driver/
  core/    Driver.c               device + symlink, IRP dispatch, the IOCTL handlers
           EventQueue.c           spinlock-guarded FIFO bridging the IRQL gap
           ProcessKey.h           fills AEGIS_PROCESS_KEY from a PEPROCESS
  modules/ ProcessMon.c           process create/exit notify callback
           ThreadMon.c            thread create/exit; flags cross-process creation
           ImageMon.c             DLL / driver image-load notify callback
           FileMon.c              minifilter: create/overwrite/write/rename/delete
           Modules.h              the Start/Stop registry new modules plug into
agent/     Agent.c                pulls the packed event stream and prints it
build.cmd  install.ps1  uninstall.ps1
```

## Prerequisites

- Visual Studio with the C++ x64 toolset, and the Windows SDK & **WDK**
  (`build.cmd` locates both itself — it needs a kit with `km\fltKernel.h` and
  `km\x64\fltMgr.lib`, which a SDK-only kit version does not have)
- x64 Windows with test signing on, then reboot:
  ```
  bcdedit /set testsigning on
  ```

## Build

From a normal prompt (it sets up the MSVC environment itself):

```
build.cmd
```

Produces `build\AegisMon.sys` (test-signed) and `build\AegisAgent.exe`.

## Run

In an **elevated** PowerShell:

```powershell
.\install.ps1            # trusts the test cert, registers + loads the minifilter
.\build\AegisAgent.exe   # streams process/thread/image/file events until Ctrl+C
.\uninstall.ps1          # unload & remove the driver
```

A minifilter is not a plain kernel service: its service type is `filesystem`,
and it declares an **altitude** under `Parameters\Instances` in the registry,
which `FltRegisterFilter` reads at first start — a missing key fails with
`STATUS_OBJECT_NAME_NOT_FOUND`. Confirm it attached with:

```
fltmc filters
```

Expected output (launch a few programs and touch some files while it runs):

```
AegisAgent: streaming process, thread, image, and file events (protocol 2). Ctrl+C to stop.
[18:42:07.391] #128   CREATE  pid=9240   ppid=6312   creator=6312   key=2f81a4c0 \Device\HarddiskVolume3\Windows\System32\notepad.exe
[18:42:07.392] #129   IMAGE   pid=9240   base=0x00007ff6a1230000 \Device\HarddiskVolume3\Windows\System32\notepad.exe
[18:42:07.394] #130   THREAD  pid=9240   tid=9244   creator=6312     [remote]
[18:42:09.118] #141   FILE    CREATE  pid=9240   key=2f81a4c0 \Device\HarddiskVolume3\Users\sonx\Desktop\notes.txt
[18:42:09.120] #142   FILE    WRITE   pid=9240   key=2f81a4c0 \Device\HarddiskVolume3\Users\sonx\Desktop\notes.txt  @0+14
[18:42:11.004] #150   EXIT    pid=9240   key=2f81a4c0
```

`key=` is the low half of the process **start key**, a 64-bit value the kernel
keeps unique for the whole boot session. PIDs get recycled, so a PID on its own
cannot tie a file write to the process instance that made it; the start key can.
The full value travels on the wire — only this display is shortened.
