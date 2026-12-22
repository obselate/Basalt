# Roadmap to v1.0

The first release focuses on the console-based Base OS. [Platform results](release-status.md) cover the configurations tested so far.

## Required before release

| Area | What remains |
| --- | --- |
| Boot and signing | Use production signing keys. Authenticate the kernel, boot settings and all seven services before they run. Reject test credentials. |
| Key generation | Generate a unique key per installation. Require a reliable source of randomness before creating keys or starting TLS. |
| Package delivery | Bring the public package catalog and update service online. Test both with production certificates on clean installations. |
| OS updates | Write and verify the entire update in an inactive slot, then switch once. Prove that power loss at any step leaves a bootable system. |
| Package upgrades | Commit package files and trust records together so a failed upgrade preserves the working version. |
| Console | Report the actual IOMMU state on every platform. |
| Builds | Fix the NativeAOT sample warnings. Fail release builds on any warning, skipped architecture or unexpected image contents. |
| Hardware | Test installation, recovery and device support on more Intel, AMD and ARM64 systems. |

## Outside the Base OS

**In development.** Graphical applications, the window manager, GPU support, Wi-Fi, Surface input drivers and the Linux and Windows compatibility host are experimental. Some have individual tests. None are part of the Base OS image or required for v1.0.

**Proposed.** Audio support, additional filesystem drivers and a .NET JIT are future package ideas. No release date has been set.

The [Base OS catalog](../docs/base-os-catalog.json) records the status of each area separately.
