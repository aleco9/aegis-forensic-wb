# Security Policy — Aegis Forensic Write Blocker (`aegis-forensic-wb`)

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 0.1.x   | Yes       |

## Forensic Safety & Integrity Guarantees

1. **Fail-Closed Policy**: Any unclassified or mutating SCSI/ATA/NVMe opcode is blocked by default when a device is in `WriteBlocked` state.
2. **Boot-Disk Protection**: The `DeviceProtectionStateMachine` explicitly prohibits placing the active OS boot volume into software write-blocked mode to prevent system deadlock.
3. **SSD Garbage Collection Disclosure**: No software write-blocker (and no hardware write-blocker that supplies power) can prevent autonomous internal controller Garbage Collection / Wear-Leveling on an energized SSD. Examiners must document this physical limitation per NIST CFTT and ISO/IEC 27037.
4. **No Live-Disk Destructive Testing**: Automated test suites MUST strictly target file-backed `VirtualBlockDeviceAdapter` images and NEVER issue raw write commands against physical host storage.
5. **Local-Only Control Plane**: `aegis-daemon` binds strictly to `127.0.0.1:17420` (loopback) by default.

## Reporting a Vulnerability

Please report security vulnerabilities or forensic bypasses privately via GitHub Security Advisories at `https://github.com/aleco9/aegis-forensic-wb/security/advisories/new`. Do not open public issues for active write-blocking bypasses.
