#!/usr/bin/env bash
set -euo pipefail

UTM_DIR="${1:-build/minios.utm}"
KERNEL_ELF="build/kernel.elf"
DISK_GB="${DISK_GB:-64}"
RAM_MB="${RAM_MB:-8192}"
CPU_CORES="${CPU_CORES:-8}"

if [[ ! -f "${KERNEL_ELF}" ]]; then
    echo "[UTM] Missing ${KERNEL_ELF}. Run 'make build INTERACTIVE=1' first."
    exit 1
fi

rm -rf "${UTM_DIR}"
mkdir -p "${UTM_DIR}/Data"

cp "${KERNEL_ELF}" "${UTM_DIR}/Data/kernel.elf"
# Create sparse virtual disk directly inside UTM Data/ (virtual DISK_GB GiB, ~0 MB host SSD!)
python3 -c "open('${UTM_DIR}/Data/disk.img', 'wb').truncate(${DISK_GB} * 1024**3)"

VM_UUID="$(uuidgen)"
KERN_UUID="$(uuidgen)"
DISK_UUID="$(uuidgen)"

cat > "${UTM_DIR}/config.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Backend</key>
	<string>QEMU</string>
	<key>ConfigurationVersion</key>
	<integer>4</integer>
	<key>Display</key>
	<array/>
	<key>Drive</key>
	<array>
		<dict>
			<key>Identifier</key>
			<string>${KERN_UUID}</string>
			<key>ImageName</key>
			<string>kernel.elf</string>
			<key>ImageType</key>
			<string>LinuxKernel</string>
			<key>Interface</key>
			<string>None</string>
			<key>InterfaceVersion</key>
			<integer>1</integer>
			<key>ReadOnly</key>
			<true/>
		</dict>
		<dict>
			<key>Identifier</key>
			<string>${DISK_UUID}</string>
			<key>ImageName</key>
			<string>disk.img</string>
			<key>ImageType</key>
			<string>Disk</string>
			<key>Interface</key>
			<string>VirtIO</string>
			<key>InterfaceVersion</key>
			<integer>1</integer>
			<key>ReadOnly</key>
			<false/>
		</dict>
	</array>
	<key>Information</key>
	<dict>
		<key>IconCustom</key>
		<false/>
		<key>Name</key>
		<string>minios-riscv64</string>
		<key>Notes</key>
		<string>minios Freestanding C++20 RISC-V 64 OS (Phase 0..9 + Interactive Shell)</string>
		<key>UUID</key>
		<string>${VM_UUID}</string>
	</dict>
	<key>Input</key>
	<dict>
		<key>MaximumUsbShare</key>
		<integer>0</integer>
		<key>UsbBusSupport</key>
		<string>Disabled</string>
		<key>UsbSharing</key>
		<false/>
	</dict>
	<key>Network</key>
	<array>
		<dict>
			<key>Hardware</key>
			<string>virtio-net-device</string>
			<key>IsolateFromHost</key>
			<false/>
			<key>MacAddress</key>
			<string>52:54:00:12:34:56</string>
			<key>Mode</key>
			<string>Emulated</string>
			<key>PortForward</key>
			<array/>
		</dict>
	</array>
	<key>QEMU</key>
	<dict>
		<key>AdditionalArguments</key>
		<array>
			<string>-bios</string>
			<string>default</string>
		</array>
		<key>BalloonDevice</key>
		<false/>
		<key>DebugLog</key>
		<false/>
		<key>Hypervisor</key>
		<false/>
		<key>InterruptRemapping</key>
		<false/>
		<key>MemoryLock</key>
		<false/>
		<key>PS2Controller</key>
		<false/>
		<key>RNGDevice</key>
		<false/>
		<key>RTCLocalTime</key>
		<false/>
		<key>TPMDevice</key>
		<false/>
		<key>TSO</key>
		<false/>
		<key>UEFIBoot</key>
		<false/>
	</dict>
	<key>Serial</key>
	<array>
		<dict>
			<key>Mode</key>
			<string>Ptty</string>
			<key>Target</key>
			<string>Auto</string>
		</dict>
	</array>
	<key>Sharing</key>
	<dict>
		<key>ClipboardSharing</key>
		<false/>
		<key>DirectoryShareMode</key>
		<string>None</string>
		<key>DirectoryShareReadOnly</key>
		<false/>
	</dict>
	<key>Sound</key>
	<array/>
	<key>System</key>
	<dict>
		<key>Architecture</key>
		<string>riscv64</string>
		<key>CPU</key>
		<string>default</string>
		<key>CPUCount</key>
		<integer>${CPU_CORES}</integer>
		<key>CPUFlagsAdd</key>
		<array/>
		<key>CPUFlagsRemove</key>
		<array/>
		<key>ForceMulticore</key>
		<false/>
		<key>JITCacheSize</key>
		<integer>0</integer>
		<key>MemorySize</key>
		<integer>${RAM_MB}</integer>
		<key>Target</key>
		<string>virt</string>
	</dict>
</dict>
</plist>
EOF

plutil -lint "${UTM_DIR}/config.plist"
echo "[UTM] Generated ${UTM_DIR} successfully (${CPU_CORES} vCPU, ${RAM_MB} MiB RAM, ${DISK_GB} GiB sparse disk)!"
