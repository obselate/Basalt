# Tested platforms

**Basalt is in development.** Run it in a disposable VM with no physical disks attached. See [Try Basalt in QEMU](try-basalt.md) to boot the console.

| Platform | Test result |
| --- | --- |
| QEMU x86_64 | Passed boot, storage, networking, blank-disk ISO installation, refusal and erase safety, reinstall data preservation, Secure Boot, A/B updates, rollback and release-signing checks. |
| QEMU ARM64 | Passed boot from disk and ISO, storage, networking, blank-disk ISO installation, refusal and erase safety, USB installation, reinstall data preservation, A/B updates and rollback. Release-signing isolation is tested only on x86_64. |
| VirtualBox | Booted the release-signed x64 UEFI ISO to the console in RAM-disk mode (VirtualBox 7.2.24, no virtual IOMMU). PCIe devices and disk installation remain unconfirmed. |
| VMware | Includes [basalt-vmware-x64.vmx](../scripts/basalt-vmware-x64.vmx) configured for UEFI, virtual VT-d, NVMe, xHCI and e1000e. Live host testing is pending. |
| Intel Surface Pro 9 | Booted on one machine with VT-d. |
| Other Intel, AMD and ARM64 hardware | Physical AMD (AMD-Vi) and ARM64 (SMMUv3) testing remains pending. |

## Current limits

- Images built from source use development keys. Release downloads are signed with release keys.
- Update recovery is tested by editing a disk image. No test cuts power during an update.
- Automatic fallback to `\EFI\BASALT.PREV` runs the already-booted kernel with the signed previous services. `install rollback` restores a matched pair.
- Signed v0.1.0 kernels are not yet revoked through a UEFI `dbx` update.
- Public HTTPS package and update servers are not online yet.
- Physical hardware coverage outside one Intel machine is unverified.

See the [v1.0 roadmap](roadmap.md) for the remaining work.
