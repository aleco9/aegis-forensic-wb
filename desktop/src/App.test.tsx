import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import App from "./App";

describe("Aegis Forensic Write Blocker Console v1.1.2", () => {
  it("renders clean Empty State (0 external drives) and dedicated internal system disk section by default", async () => {
    render(<App />);
    expect(screen.getByText("Aegis Forensic Write Blocker")).toBeInTheDocument();
    expect(screen.getByText("Auto-Bloquear Nuevos Dispositivos")).toBeInTheDocument();

    // Compact SSD Garbage Collection disclosure is visible and expandable
    expect(
      screen.getByText(/Nota pericial SSD\/NVMe: Ningún bloqueador por software detiene/i)
    ).toBeInTheDocument();
    fireEvent.click(screen.getByText("Ver nota pericial completa"));
    expect(
      screen.getByText(/Advertencia Pericial Obligatoria — SSD \/ NVMe Garbage Collection/i)
    ).toBeInTheDocument();

    await waitFor(() => {
      // Calm status pill when 0 real external drives are connected
      expect(
        screen.getByText("Sin USB / Discos Externos Conectados — Listo para Proteger")
      ).toBeInTheDocument();
      // Empty State card + 3 visual steps + Lab button
      expect(
        screen.getByText("No hay ningún USB ni disco externo conectado")
      ).toBeInTheDocument();
      expect(screen.getByText("1. Conecta tu USB o disco externo")).toBeInTheDocument();
      expect(
        screen.getByText("2. Queda protegido automáticamente en Solo Lectura")
      ).toBeInTheDocument();
      expect(
        screen.getByText("3. Pulsa «Permitir Escritura» solo si necesitas guardar archivos en él")
      ).toBeInTheDocument();
      expect(
        screen.getByRole("button", {
          name: /Probar con Discos Virtuales de Simulación \(Laboratorio\)/i,
        })
      ).toBeInTheDocument();

      // Virtual witness drives are hidden by default
      expect(screen.queryByText(/Aegis Virtual USB Witness Media/i)).not.toBeInTheDocument();

      // Dedicated internal system disk section
      expect(
        screen.getByText("Disco Interno de esta Computadora (Excluido del bloqueo)")
      ).toBeInTheDocument();
      expect(
        screen.getByText("DISCO DE TU COMPUTADORA (FUNCIONA NORMAL)")
      ).toBeInTheDocument();
      expect(screen.getByText("Apple Fabric NVMe System SSD")).toBeInTheDocument();

      // Simplified 4 KPI cards
      expect(screen.getByText("Disco de tu Computadora")).toBeInTheDocument();
      expect(screen.getByText("Externos Protegidos (Solo Lectura)")).toBeInTheDocument();
      expect(screen.getByText("Externos con Escritura Permitida")).toBeInTheDocument();
      expect(screen.getByText("Intentos de Escritura Bloqueados")).toBeInTheDocument();

      // DriverHealth footer with v1.1.2
      expect(screen.getByText(/aegis_virtual_hal/i)).toBeInTheDocument();
      expect(screen.getByText(/v1\.1\.2/i)).toBeInTheDocument();
    });
  });

  it("toggles between Spanish and English cleanly", async () => {
    render(<App />);
    await waitFor(() => {
      expect(
        screen.getByText("No hay ningún USB ni disco externo conectado")
      ).toBeInTheDocument();
    });

    const toggleBtn = screen.getByLabelText("Toggle Language");
    fireEvent.click(toggleBtn);

    expect(screen.getByText("Auto-Block New Devices")).toBeInTheDocument();
    expect(
      screen.getByText("No External Drives Connected — Ready to Protect")
    ).toBeInTheDocument();
    expect(
      screen.getByText("No USB or external drive is currently connected")
    ).toBeInTheDocument();
    expect(
      screen.getByText("This Computer's Internal System Disk (Excluded from write-blocking)")
    ).toBeInTheDocument();
    expect(screen.getByText("Connected Devices")).toBeInTheDocument();
    expect(screen.getByText("Forensic Self-Audit (NIST)")).toBeInTheDocument();
    expect(screen.getByText("Hash Verifier & Safe Copy")).toBeInTheDocument();
  });

  it("enables Simulation Mode, runs 2-step unlock, emergency re-lock, live Self-Test, Read-Only SMART, and hides simulation", async () => {
    render(<App />);
    await waitFor(() => {
      expect(
        screen.getByText("No hay ningún USB ni disco externo conectado")
      ).toBeInTheDocument();
    });

    // Enable Simulation Mode via toolbar toggle pill
    fireEvent.click(
      screen.getByRole("button", { name: /Modo Simulación \(3 discos de prueba\)/i })
    );

    await waitFor(() => {
      expect(screen.getByText("Modo Simulación (Laboratorio) Activo")).toBeInTheDocument();
      expect(screen.getAllByText(/Aegis Virtual USB Witness Media/i).length).toBeGreaterThan(0);
      expect(screen.getByText(/Todos los Medios Externos Protegidos \(3\/3\)/i)).toBeInTheDocument();
      expect(
        screen.getByText(/Este dispositivo está protegido en Solo Lectura/i)
      ).toBeInTheDocument();
    });

    // Live Self-Test & Read-Only SMART in Device Inspector
    fireEvent.click(screen.getByText("Verificar Bloqueo Real (Self-Test)"));
    await waitFor(() => {
      expect(screen.getByText("AUTO-PRUEBA APROBADA")).toBeInTheDocument();
      expect(screen.getByText(/LBA 0: EB 52 90/i)).toBeInTheDocument();
    });

    fireEvent.click(screen.getByText("Leer SMART (Solo Lectura)"));
    await waitFor(() => {
      expect(screen.getByText(/SMART: HEALTHY/i)).toBeInTheDocument();
      expect(screen.getByText(/Temperatura: 32°C/i)).toBeInTheDocument();
    });

    // 2-step confirmation modal for Permitir Escritura (1-click reason + 6-digit OTP PIN)
    fireEvent.click(screen.getAllByText("Permitir Escritura")[0]);
    expect(
      screen.getByText(/Confirmación en 2 Pasos — Permitir Escritura en Disco Externo/i)
    ).toBeInTheDocument();

    const confirmBtn = screen.getByRole("button", { name: "Confirmar y Permitir Escritura" });
    expect(confirmBtn).toBeDisabled();

    // Wait for 6-digit PIN to be issued
    let issuedPin = "";
    await waitFor(() => {
      const pinText = screen.getByTestId("expected-auth-pin").textContent ?? "";
      issuedPin = pinText.replace(/\s+/g, "");
      expect(issuedPin).toMatch(/^\d{6}$/);
    });

    // Step 1: Click quick reason chip
    fireEvent.click(screen.getByRole("button", { name: "Guardar imagen forense" }));
    expect(confirmBtn).toBeDisabled();

    // Step 2: Wrong 6 digits keep button disabled
    const wrongPin = issuedPin === "111111" ? "222222" : "111111";
    for (let i = 0; i < 6; i += 1) {
      fireEvent.change(screen.getByLabelText(`PIN dígito ${i + 1}`), {
        target: { value: wrongPin[i] },
      });
    }
    expect(confirmBtn).toBeDisabled();
    expect(
      screen.getByText(/El PIN ingresado no coincide con los 6 dígitos mostrados arriba/i)
    ).toBeInTheDocument();

    // Enter exact 6-digit PIN across the 6 OTP boxes
    for (let i = 0; i < 6; i += 1) {
      fireEvent.change(screen.getByLabelText(`PIN dígito ${i + 1}`), {
        target: { value: issuedPin[i] },
      });
    }
    expect(confirmBtn).toBeEnabled();

    fireEvent.click(confirmBtn);
    await waitFor(() => {
      expect(screen.getByText(/Re-Bloquear Destinos Activos \(1\)/i)).toBeInTheDocument();
    });

    // Clicking emergency re-lock returns all external media to protected state
    fireEvent.click(screen.getByText(/Re-Bloquear Destinos Activos \(1\)/i));
    await waitFor(() => {
      expect(screen.getByText(/Todos los Medios Externos Protegidos \(3\/3\)/i)).toBeInTheDocument();
    });

    // Hide Simulation returns to clean Empty State
    fireEvent.click(screen.getByRole("button", { name: "Ocultar Simulación" }));
    await waitFor(() => {
      expect(
        screen.getByText("No hay ningún USB ni disco externo conectado")
      ).toBeInTheDocument();
    });
  });

  it("executes 3-stage Daubert validation wizard", async () => {
    render(<App />);
    await waitFor(() => {
      expect(screen.getByText("Autotest y Certificación")).toBeInTheDocument();
    });
    fireEvent.click(screen.getByText("Autotest y Certificación"));
    fireEvent.click(screen.getByText("Ejecutar Validación Empírica (Medio Testigo Virtual)"));

    await waitFor(() => {
      expect(
        screen.getByText(/VALIDACIÓN APROBADA — INTEGRIDAD BIT-A-BIT 100%/i)
      ).toBeInTheDocument();
    });
  });

  it("computes multi-hash and acquires raw bitstream image in Hash & Safe Copy tab", async () => {
    render(<App />);
    await waitFor(() => {
      expect(screen.getByText("Hash y Copia Segura")).toBeInTheDocument();
    });
    fireEvent.click(screen.getByText("Hash y Copia Segura"));
    fireEvent.click(screen.getByText("Calcular Multi-Hash"));
    await waitFor(() => {
      expect(screen.getByText(/9f86d081884c7d659a2feaa0c55ad015/i)).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole("button", { name: "Adquirir Imagen Raw (Solo Lectura)" }));
    await waitFor(() => {
      expect(screen.getByText(/VERIFIED MATCH: PASS \(100%\)/i)).toBeInTheDocument();
    });
  });
});
