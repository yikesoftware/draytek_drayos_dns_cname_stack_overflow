# Vigor2962 emulation

Emulation environment for the CNAME2SHELL PoC (DrayTek Vigor2962 v4.4.6.3).

## Extract

The emulation materials are provided as `artifacts/vigor2962_emu.tar.gz`.
Extract the archive inside `artifacts/` (this directory is ignored by git) or
outside the repository:

```sh
cd artifacts
tar -xzf vigor2962_emu.tar.gz
cd vigor2962_emu
```

The extracted directory contains:

| File | Description |
|---|---|
| `Image` | Vendor ARM64 Linux kernel from the Vigor2962 v4.4.6.3 firmware |
| `rootfs.img` | Writable vendor rootfs with the emulation hooks and WAN1 preconfigured as `192.168.102.15/24`; DrayOS configuration persists in this image |
| `network-init.sh` | Creates the host bridges, five TAPs and the `v2962-test` network namespace |
| `run.sh` | Starts the outer QEMU (vendor Linux + inner DrayOS) |

## Requirements

- Required commands: `qemu-system-aarch64`, `ip`, `nft`, `python3`, `flock`, `telnet`, `timeout`
- `/dev/net/tun` must be available for the TAP devices
- The access examples also use `ping` and `curl`
- `network-init.sh` requires root; about 2 GB RAM and 1 GB free disk

## Start

```sh
sudo ./network-init.sh up
./run.sh
```

Wait about two to three minutes for the vendor Linux and the inner DrayOS to
finish booting. The QEMU console is attached to the current terminal. WAN1 is
already configured as `192.168.102.15/24` in the bundled image.

## Test access

```sh
sudo ip netns exec v2962-test runuser -u "$USER" -- sh
ping -c 1 192.168.1.1
curl -k https://192.168.1.1/weblogin.htm
```

- LAN: `192.168.1.254/24`
- WAN: `192.168.102.254/24`

## Debug access

The emulation adds an unauthenticated root shell on the outer Linux at
`192.168.1.250:2233`. It is an emulation-only entry point added manually to
access the outer Linux and does not exist on a physical device. Use it only in
the isolated test environment:

```sh
sudo ip netns exec v2962-test runuser -u "$USER" -- telnet 192.168.1.250 2233
```

## Stop and cleanup

`Ctrl-C` stops QEMU; the `rootfs.img` image keeps its state. Then remove the
network setup:

```sh
sudo ./network-init.sh down
```

To reset the emulation, stop QEMU and extract `rootfs.img` again from the
bundle archive.

## Difference Analysis

Known differences between the emulation and a physical Vigor2962 affect how the
PoC must be parameterized.

| | Physical device | This emulation |
|---|---|---|
| Boot DTB | U-Boot `fdt_name=armada-3720-dray2962-musdk.dtb` (MUSDK/DPDK variant) | QEMU `-M virt` generated DTB; no vendor DTB is passed |
| Inner DrayOS platform | `cavium`, written by the vendor `qemu.sh` (MUSDK/DPDK control path) | `x86`, forced through the `vigor.drayos_platform=x86` kernel argument (`run.sh` default) |
| DrayOS memory layout | `cavium` task-stack layout | `x86` task-stack layout |

- **Boot DTB**: the physical device boots the vendor kernel with the MUSDK DTB selected by U-Boot (`armada-3720-dray2962-musdk.dtb`), so its init chain takes the MUSDK/DPDK path. The emulation boots the same kernel through QEMU `-M virt`; QEMU generates its own DTB and neither vendor DTB is used.
- **Platform flag**: the vendor `qemu.sh` derives the platform from `bootdpdk` and writes `cavium` (or `xdpdk` when `bootdpdk=0`) to the loader's platform file. The emulation `qemu.sh` bypasses that logic and writes the value supplied through the `vigor.drayos_platform` kernel argument; `run.sh` defaults to `x86`.

**Different platform parameters make DrayOS build different in-memory layouts during boot, including the task-stack layout. This emulation uses the `x86` platform, while a physical device uses `cavium` by default. For this reason the fixed stack addresses used by the PoC payload must be re-derived and fine-tuned for the target platform; a payload validated against the `x86` emulation profile cannot be reused unchanged on a real device.**

## Notes

- The bundle contains vendor firmware content; use it only for authorized
  security testing and research.
- Do not bridge the emulated WAN TAPs to a real network.
