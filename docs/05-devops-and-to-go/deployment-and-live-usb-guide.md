# Guía de Despliegue DevOps y Perfiles Portátiles "To Go" (Live Linux & WinFE)

## 1. Linux (Estación Forense y Live USB "To Go")

1. Instalar regla `udev` de bloqueo automático en kernel:
   ```bash
   sudo cp deploy/linux/99-aegis-forensic-wb.rules /etc/udev/rules.d/
   sudo udevadm control --reload-rules
   ```
2. Instalar servicio `systemd` endurecido:
   ```bash
   sudo cp deploy/linux/aegis-wb-daemon.service /etc/systemd/system/
   sudo systemctl daemon-reload && sudo systemctl enable --now aegis-wb-daemon
   ```
3. Empaquetar perfil portátil para USB Live Linux (CAINE / Debian Live):
   ```bash
   bash deploy/to-go/build-live-linux-togo.sh ./dist/aegis-linux-togo
   ```

## 2. Windows 10/11 y WinFE ("To Go")

1. Deshabilitar automontaje, limpiar puntos de montaje y activar `StorageDevicePolicies\WriteProtect`:
   ```powershell
   .\deploy\windows\install-driver-testsign.ps1
   ```
2. (Opcional — Laboratorio con Test-Signing) Instalar controlador KMDF UpperDisk Filter:
   ```powershell
   .\deploy\windows\install-driver-testsign.ps1 -EnableTestSigning -InstallFilterDriver
   ```
3. Preparar paquete portátil WinFE (`SAN Policy = OfflineAll`):
   ```powershell
   .\deploy\to-go\winfe-togo-setup.ps1
   ```

## 3. macOS (LaunchDaemon + DiskArbitration)

```bash
sudo cp deploy/macos/org.aegisforensics.wb.plist /Library/LaunchDaemons/
sudo launchctl load -w /Library/LaunchDaemons/org.aegisforensics.wb.plist
```
