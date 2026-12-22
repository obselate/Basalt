# Kernel development rules

Read these rules before changing the kernel or a system service. The [architecture guide](architecture.md) describes the parts each process owns.

## Memory and isolation

- Keep kernel code, data, stacks and descriptor tables in the supervisor-only upper half of the address space. Reserve the first 64 KB as a null guard.
- Keep write protection enabled. A page must never be writable and executable at the same time. Map each executable section with its own permissions and guard every thread stack.
- Access shared user data through pinned physical frames. Keep user memory protections enabled in system calls.
- Size memory accounting from detected RAM. Zero frames before mapping them, reserve emergency capacity and check frame conservation.
- Complete invalidation on all affected CPUs before reusing mappings or frames. Track all active CPUs, including systems with more than 64 cores.

## Scheduling and system calls

- Use UEFI and ACPI on baseline x86_64 and ARM64. Keep legacy PC devices and periodic ticks out of the boot path.
- Give each CPU its own interrupt, syscall and scheduling state. Preserve user registers, vector state and thread-local storage across interrupts and context switches.
- Protect shared state with interrupt-safe locks in rank order. Use one-shot deadlines and disarm unused timers.
- Keep the 15-call ABI stable. Validate the syscall entry path, return addresses and flags. Reject stale generations and any grant that increases rights. Transfer handles atomically.
- Keep device drivers, application runtimes, filesystems, networking, graphics, garbage collection and test programs outside the kernel.

## Drivers and services

- Deny device access until DMA and interrupt remapping are active. Mediate interrupts and keep MSI-X tables out of user mappings.
- Disable bus mastering and complete device translation invalidation before releasing DMA memory. Quarantine affected frames if invalidation fails.
- Give each service a private heap. Use shared memory for bulk transfers. Keep optional packages and verification programs off the Base OS boot partition.
- Keep project dependencies within their layer or below it. The order is SDK, Base OS, packages, then verification.

## Verification

Build one kernel per architecture for all profiles. Keep the pinned ABI client unchanged. Run the [verification suite](verification.md) with warnings treated as errors. Require matching rebuild hashes, complete XML documentation, clean register audits and live tests on both architectures.
