param(
    [ValidateSet("x64", "arm64")]
    [string]$Arch = "x64",
    [string]$Iso = "",
    [string]$Disk = "",
    [string]$Size = "8G",
    [string]$Ram = "1G",
    [int]$Cpus = 4,
    [string]$Firmware = "",
    [switch]$Headless,
    [switch]$LiveOnly
)

$ErrorActionPreference = "Stop"

if ($Arch -eq "x64") {
    $qemuBin = "qemu-system-x86_64"
    if ([string]::IsNullOrEmpty($Iso)) { $Iso = "artifacts\basalt-base-x64.iso" }
    if ([string]::IsNullOrEmpty($Disk)) { $Disk = "artifacts\basalt-x64-disk.qcow2" }
    $fwCandidates = @(
        "C:\Program Files\qemu\share\edk2-x86_64-code.fd",
        "C:\Program Files\QEMU\share\edk2-x86_64-code.fd"
    )
} else {
    $qemuBin = "qemu-system-aarch64"
    if ([string]::IsNullOrEmpty($Iso)) { $Iso = "artifacts\basalt-arm64-base.iso" }
    if ([string]::IsNullOrEmpty($Disk)) { $Disk = "artifacts\basalt-arm64-disk.qcow2" }
    $fwCandidates = @(
        "C:\Program Files\qemu\share\edk2-aarch64-code.fd",
        "C:\Program Files\QEMU\share\edk2-aarch64-code.fd"
    )
}

if (-not (Test-Path $Iso)) {
    throw "ISO not found: $Iso"
}

if ([string]::IsNullOrEmpty($Firmware)) {
    foreach ($cand in $fwCandidates) {
        if (Test-Path $cand) {
            $Firmware = $cand
            break
        }
    }
}
if ([string]::IsNullOrEmpty($Firmware) -or -not (Test-Path $Firmware)) {
    throw "UEFI firmware not found for $Arch. Pass -Firmware PATH."
}

$accel = "tcg"
if ($Arch -eq "x64") {
    $accelHelp = & $qemuBin -accel help 2>$null
    if ($accelHelp -match "whpx") {
        $accel = "whpx"
    }
}

$qemuArgs = @(
    "-nodefaults",
    "-no-reboot",
    "-smp", "$Cpus",
    "-m", $Ram,
    "-accel", $accel,
    "-netdev", "user,id=net0",
    "-device", "e1000e,netdev=net0,rombar=0",
    "-device", "qemu-xhci,id=xhci,msix=on",
    "-device", "usb-kbd,bus=xhci.0"
)

if ($Headless) {
    $qemuArgs += @("-display", "none", "-vga", "none", "-serial", "stdio")
} elseif ($Arch -eq "x64") {
    $qemuArgs += @("-vga", "std", "-serial", "stdio")
} else {
    $qemuArgs += @("-device", "ramfb", "-serial", "stdio")
}

if ($Arch -eq "x64") {
    $qemuArgs += @(
        "-machine", "q35,kernel-irqchip=split,i8042=off",
        "-device", "intel-iommu,intremap=on,caching-mode=on,eim=on",
        "-cpu", "max",
        "-drive", "if=pflash,format=raw,readonly=on,file=$Firmware",
        "-drive", "if=none,id=cd0,media=cdrom,readonly=on,file=$Iso",
        "-device", "ide-cd,drive=cd0,bootindex=2"
    )
} else {
    $qemuArgs += @(
        "-machine", "virt,gic-version=3,its=on,iommu=smmuv3",
        "-bios", $Firmware,
        "-cpu", "cortex-a57",
        "-drive", "if=none,id=cd0,media=cdrom,readonly=on,file=$Iso",
        "-device", "usb-storage,drive=cd0,bus=xhci.0,bootindex=2"
    )
}

if (-not $LiveOnly) {
    $diskDir = Split-Path -Parent $Disk
    if (-not [string]::IsNullOrEmpty($diskDir) -and -not (Test-Path $diskDir)) {
        New-Item -ItemType Directory -Force -Path $diskDir | Out-Null
    }
    if (-not (Test-Path $Disk)) {
        & qemu-img create -f qcow2 $Disk $Size
        if ($LASTEXITCODE -ne 0) {
            throw "qemu-img create failed with exit code $LASTEXITCODE"
        }
    }
    $qemuArgs += @(
        "-drive", "if=none,id=nvme0,format=qcow2,file=$Disk",
        "-device", "nvme,drive=nvme0,serial=BASALT01,bootindex=1"
    )
}

& $qemuBin @qemuArgs
exit $LASTEXITCODE
