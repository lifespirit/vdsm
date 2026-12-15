# Native RBD: offline shutdown-marker recovery

The native RBD storage domain maps only its shared service lock image
through krbd for LVM and SANLock. VM disks use libvirt/librbd directly.

A failed or interrupted monitor shutdown leaves a root-owned marker at
`/var/lib/vdsm/rbd/shutdown/<sdUUID>.json`. A VDSM restart must not
automatically remove it. Never manually `rm` this marker.

## Prerequisites

1. Drain the hypervisor using oVirt and confirm that no active VM, image
   transfer, SPM operation, or external user uses this RBD domain.
2. Perform required fencing / host isolation. **The tool does not fence any
   host and cannot prove that other hosts are safe.** Do not proceed when
   fencing or distributed ownership is uncertain.
3. As root, prevent VDSM automatic restarts and stop it:

   `systemctl mask --runtime --now vdsmd.service`

   This may disrupt other workloads on this hypervisor. Check the service
   is stopped; do not run recovery on a host that must keep serving VMs.

4. Leave supervdsmd, sanlock and libvirt available for local verification.
5. Inspect the read-only report:

   `rbd-recover <sdUUID> --status`

   Every local check must pass, and the marker must exist. In particular,
   a missing/inaccessible service VG is *not* automatically safe.

6. Only after independent confirmation of fencing and no external consumers:

   `rbd-recover <sdUUID> --recover --fencing-confirmed`

   This command rechecks stopped/masked VDSM, empty active libvirt domains,
   absent local sanlock lockspace and inactive service LVs before removing
   the marker. It does **not** unmap krbd, delete LVM, destroy RBD images,
   release remote leases, or restart services.

7. After resolving the original fault and verifying shared storage and
   leases, allow VDSM to start again:

   `systemctl unmask --runtime vdsmd.service`

   Start VDSM through the normal host-management workflow.

## Failure behaviour

All errors are fail-closed. A nonzero exit status means the marker is
retained. Do not bypass these checks or assume successful local checks are
proof of cluster-wide safety. This is a preliminary administrative recovery
workflow pending two-host SANLock/Ceph integration validation.
