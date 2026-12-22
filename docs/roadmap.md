# Roadmap to v1.0

The first release focuses on the console-based Base OS. [Platform results](release-status.md) cover the configurations tested so far.

## Required before release

| Area | What remains |
| --- | --- |
| Production signing | Generate and back up offline production keys outside the repository and sign release images with them. |
| Package delivery | Bring the public package catalog and update service online with production certificates and test clean installations on both architectures. |
| Hardware | Test installation, recovery and device support on physical AMD and ARM64 systems, plus more Intel machines. |

## Outside the Base OS

**In development.** Graphical applications, the window manager, GPU support, Wi-Fi, Surface input drivers and the Linux and Windows compatibility host are experimental. Some have individual tests. None are part of the Base OS image or required for v1.0.

**Proposed.** Audio support, additional filesystem drivers and a .NET JIT are future package ideas. No release date has been set.

The [Base OS catalog](../docs/base-os-catalog.json) records the status of each area separately.
