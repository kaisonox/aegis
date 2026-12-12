# Aegis

A Windows kernel-mode EDR (Endpoint Detection & Response), built incrementally.
It starts as the smallest thing that matters: a kernel driver and a user-mode
agent that can **talk to each other**, then grows real eyes. The driver watches
process, thread, image-load, file, and network activity from the kernel, writes
each event into a ring it shares with the agent, and the agent reads the records
straight out of that memory.

Process was the first source; thread and image-load slotted in behind the same
queue and wire contract without touching the transport. File activity could
not: it arrives through a **minifilter** — a different driver model, with the
unload path owned by the Filter Manager and callbacks that run above
`PASSIVE_LEVEL`. Connections need a third model again, a **WFP callout**,
and they bring a problem none of the earlier sources had: the callback is told
which PID owns a connection and nothing else, so the driver has to keep its own
PID-to-start-key map to say which *run* of that PID it was.

> ⚠️ **For test/educational use.** Aegis loads a test-signed kernel
> driver. Run it only on a machine with test signing enabled that you are willing
> to break — kernel bugs bluescreen the box.

## Components

| Name | Kind | Output | Role |
|------|------|--------|------|
| **AegisMon** | kernel driver + minifilter + WFP callout | `AegisMon.sys` | Watches process/thread/image/file/network events and publishes them into the shared ring |
| **AegisAgent** | user-mode agent | `AegisAgent.exe` | Checks the protocol version, maps the ring, drains it and prints it |

## Layout

```
common/    AegisDriverProtocol.h  kernel⇄agent contract (event header + payloads)
driver/
  core/    Driver.c               device + symlink, IRP dispatch, the IOCTL handlers
           EventRing.c            shared ring + the IRP that waits on it
           ProcessKey.h           fills AEGIS_PROCESS_KEY from a PEPROCESS
           ProcessTable.c         PID -> start key, readable at DISPATCH_LEVEL
  modules/ ProcessMon.c           process create/exit notify callback
           ThreadMon.c            thread create/exit; flags cross-process creation
           ImageMon.c             DLL / driver image-load notify callback
           FileMon.c              minifilter: create/overwrite/write/rename/delete
           NetMon.c               WFP callout: outbound connect, inbound accept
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
.\build\AegisAgent.exe   # streams process/thread/image/file/net events until Ctrl+C
.\uninstall.ps1          # unload & remove the driver
```

A minifilter is not a plain kernel service: its service type is `filesystem`,
and it declares an **altitude** under `Parameters\Instances` in the registry,
which `FltRegisterFilter` reads at first start — a missing key fails with
`STATUS_OBJECT_NAME_NOT_FOUND`. Confirm it attached with:

```
fltmc filters
```

Expected output (launch a few programs, touch some files, open a page):

```
AegisAgent: streaming process, thread, image, file, and network events (protocol 4, 4096 KiB ring). Ctrl+C to stop.
[18:42:07.391] #128   CREATE  pid=9240   ppid=6312   creator=6312   key=2f81a4c0 \Device\HarddiskVolume3\Windows\System32\notepad.exe
[18:42:07.392] #129   IMAGE   pid=9240   base=0x00007ff6a1230000 \Device\HarddiskVolume3\Windows\System32\notepad.exe
[18:42:07.394] #130   THREAD  pid=9240   tid=9244   creator=6312     [remote]
[18:42:09.118] #141   FILE    CREATE  pid=9240   key=2f81a4c0 \Device\HarddiskVolume3\Users\sonx\Desktop\notes.txt
[18:42:09.120] #142   FILE    WRITE   pid=9240   key=2f81a4c0 \Device\HarddiskVolume3\Users\sonx\Desktop\notes.txt  @0+14
[18:42:10.337] #147   NET     out tcp   pid=9240   key=2f81a4c0 192.168.1.24:62853 -> 104.20.23.154:80
[18:42:10.341] #148   NET     in  tcp   pid=4      key=00000000 127.0.0.1:2259 -> 127.0.0.1:59725  [pid-only]
[18:42:11.004] #150   EXIT    pid=9240   key=2f81a4c0
```

`key=` is the low half of the process **start key**, a 64-bit value the kernel
keeps unique for the whole boot session. PIDs get recycled, so a PID on its own
cannot tie a file write to the process instance that made it; the start key can.
The full value travels on the wire — only this display is shortened.

`[pid-only]` on a network line means the opposite: the driver knew the PID but
not which process instance it was. WFP hands the classify callback a bare PID,
so the key comes from a table the driver fills from the process and file
monitors — and a process that was already running when the driver loaded, and
has not touched a file since, is not in it yet.

The callouts are inspection-only. ALE_AUTH is a terminating layer, so the same
callback could return `FWP_ACTION_BLOCK` and drop the connection; that is where
a response path would attach, and Aegis deliberately only watches.

## The event ring

Events do not travel in an IOCTL buffer. The driver allocates one 4 MiB region
of non-paged memory, describes it with an MDL, and maps it into the agent, which
reads records out of it directly — nothing is copied on the way to user mode.

Publishing is lock-free: a producer claims a byte range with one interlocked add
and commits the record by writing its `Size` last, so several CPUs can be
mid-write at once and the reader simply stops at the first record that is not
finished yet. The price is that **records are ordered by commit, not by
sequence** — two events can appear with their `Sequence` numbers the wrong way
round, and a server that cares about order has to sort by it rather than trust
arrival.

An agent with nothing to read blocks in `IOCTL_AEGIS_WAIT_EVENTS` instead of
polling; the driver holds that IRP and completes it on the next commit. Idle
costs no wakeups.

Drops are counted in the ring header rather than reported as an event, because
the moment there is no room for an event is exactly the moment there is no room
for a record saying so:

```
DROPPED 662 events so far (#10456..#11139)
```

One consequence worth knowing: **unloading is refused while the ring is mapped**
(`fltmc unload` returns `0x801f0010`), because the memory the driver would free
is still mapped into the agent. Stop `AegisAgent.exe` first.
