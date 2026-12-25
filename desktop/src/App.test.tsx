import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import App from "./App";

describe("Aegis Forensic Write Blocker Console", () => {
  it("renders Spanish judicial terminology, contextual protection status, and device details", async () => {
    render(<App />);
    expect(screen.getByText("Aegis Forensic Write Blocker")).toBeInTheDocument();
    expect(screen.getByText("Auto-Bloquear Nuevos Dispositivos")).toBeInTheDocument();
    expect(
      screen.getByText(/Advertencia Pericial Obligatoria — SSD \/ NVMe Garbage Collection/i)
    ).toBeInTheDocument();

    await waitFor(() => {
      expect(screen.getAllByText(/Aegis Virtual USB Witness Media/i).length).toBeGreaterThan(0);
      expect(screen.getByText(/Todos los Medios Externos Protegidos \(3\/3\)/i)).toBeInTheDocument();
      expect(
        screen.getByText(/Todo dispositivo que conectes a esta computadora quedará bloqueado/i)
      ).toBeInTheDocument();
      expect(screen.getByText(/disco C:\\ o D:\\ según corresponda/i)).toBeInTheDocument();
      expect(screen.getByText("Disco del Sistema (Excepción)")).toBeInTheDocument();
    });
  });

  it("toggles between Spanish and English cleanly", async () => {
    render(<App />);
    await waitFor(() => {
      expect(screen.getAllByText(/Aegis Virtual USB Witness Media/i).length).toBeGreaterThan(0);
    });
    const toggleBtn = screen.getByLabelText("Toggle Language");
    fireEvent.click(toggleBtn);
    expect(screen.getByText("Auto-Block New Devices")).toBeInTheDocument();
    expect(screen.getByText(/All External Media Protected \(3\/3\)/i)).toBeInTheDocument();
  });

  it("guides 2-step confirmation modal and activates emergency re-lock when destination is authorized", async () => {
    render(<App />);
    await waitFor(() => {
      expect(screen.getAllByText("Autorizar Destino (L/E)").length).toBeGreaterThan(0);
    });
    fireEvent.click(screen.getAllByText("Autorizar Destino (L/E)")[0]);
    expect(
      screen.getByText(/Doble Confirmación Pericial — Autorizar Destino Lectura\/Escritura/i)
    ).toBeInTheDocument();

    const confirmBtn = screen.getByRole("button", { name: "Confirmar Autorización L/E" });
    expect(confirmBtn).toBeDisabled();

    // Step 1: Use quick template button
    fireEvent.click(screen.getByText(/Usar motivo estándar/i));
    expect(confirmBtn).toBeDisabled();

    // Step 2: Enter exact confirmation code
    const tokenInput = screen.getByPlaceholderText(/Escriba o pegue aquí el código mostrado arriba/i);
    fireEvent.change(tokenInput, { target: { value: "AUTHORIZE-RW-virt-usb-01" } });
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
  });

  it("executes 3-stage Daubert validation wizard", async () => {
    render(<App />);
    await waitFor(() => {
      expect(screen.getAllByText(/Aegis Virtual USB Witness Media/i).length).toBeGreaterThan(0);
    });
    fireEvent.click(screen.getByText("Validación Daubert / NIST CFTT"));
    fireEvent.click(screen.getByText("Ejecutar Validación Empírica (Medio Testigo Virtual)"));

    await waitFor(() => {
      expect(
        screen.getByText(/VALIDACIÓN APROBADA — INTEGRIDAD BIT-A-BIT 100%/i)
      ).toBeInTheDocument();
    });
  });

  it("computes multi-hash and acquires raw bitstream image in Tab 4", async () => {
    render(<App />);
    await waitFor(() => {
      expect(screen.getAllByText(/Aegis Virtual USB Witness Media/i).length).toBeGreaterThan(0);
    });
    fireEvent.click(screen.getByText("Multi-Hash e Imagen Raw"));
    fireEvent.click(screen.getByText("Calcular Multi-Hash"));
    await waitFor(() => {
      expect(screen.getByText(/9f86d081884c7d659a2feaa0c55ad015/i)).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole("button", { name: "Adquirir Imagen Raw (Solo Lectura)" }));
    await waitFor(() => {
      expect(screen.getByText(/VERIFIED MATCH: PASS \(100%\)/i)).toBeInTheDocument();
    });
  });

  it("renders 4th KPI, Master-Detail inspector, live Self-Test, Read-Only SMART, and DriverHealth footer", async () => {
    render(<App />);
    await waitFor(() => {
      expect(screen.getByText("Escrituras Rechazadas")).toBeInTheDocument();
      expect(screen.getByText("Inspector Pericial de Dispositivo")).toBeInTheDocument();
      expect(screen.getByText(/aegis_virtual_hal/i)).toBeInTheDocument();
    });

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
  });
});
