# Tested platforms

**Basalt is in development.** Use a disposable VM with no physical disks attached. The [QEMU example](verification.md#boot-the-x64-console) runs entirely in memory.

| Platform | Test result |
| --- | --- |
| QEMU x86_64 and ARM64 | Passed boot, storage, networking and virtual disk installation tests. |
| VirtualBox | Worked in limited testing. Device coverage is unconfirmed. |
| Intel Surface Pro 9 | Booted on one machine. |
| Other Intel, AMD and ARM64 hardware | Further testing needed. |

## Known issues

- Without an IOMMU, `system status` can incorrectly report `iommu active`. Check the kernel boot log for `active=0 kind=none`.
- An interrupted update can leave an incomplete installation. Use disposable storage.

See the [v1.0 roadmap](roadmap.md) for the remaining work and the status of optional packages.
