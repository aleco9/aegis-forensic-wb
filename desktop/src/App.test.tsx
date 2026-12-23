import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import App from "./App";

describe("Aegis Forensic Write Blocker Console", () => {
  it("renders Spanish judicial terminology by default with SSD GC alert", async () => {
    render(<App />);
    expect(screen.getByText("Aegis Forensic Write Blocker")).toBeInTheDocument();
    expect(screen.getByText("Auto-Bloquear Nuevos Dispositivos")).toBeInTheDocument();
    expect(screen.getByText("Bloquear Todo Medio Externo")).toBeInTheDocument();
    expect(
      screen.getByText(/Advertencia Pericial Obligatoria — SSD \/ NVMe Garbage Collection/i)
    ).toBeInTheDocument();

    await waitFor(() => {
      expect(screen.getByText(/Aegis Virtual USB Witness Media/i)).toBeInTheDocument();
    });
  });

  it("toggles between Spanish and English cleanly", async () => {
    render(<App />);
    await waitFor(() => {
      expect(screen.getByText(/Aegis Virtual USB Witness Media/i)).toBeInTheDocument();
    });
    const toggleBtn = screen.getByLabelText("Toggle Language");
    fireEvent.click(toggleBtn);
    expect(screen.getByText("Auto-Block New Devices")).toBeInTheDocument();
    expect(screen.getByText("Block All External Media")).toBeInTheDocument();
  });

  it("enforces double confirmation modal for Authorized Destination RW", async () => {
    render(<App />);
    await waitFor(() => {
      expect(screen.getAllByText("Autorizar Destino (L/E)").length).toBeGreaterThan(0);
    });
    fireEvent.click(screen.getAllByText("Autorizar Destino (L/E)")[0]);
    expect(
      screen.getByText(/Doble Confirmación Pericial — Autorizar Destino Lectura\/Escritura/i)
    ).toBeInTheDocument();

    // Submitting without reason/token fails with validation error
    fireEvent.click(screen.getByText("Confirmar Autorización L/E"));
    await waitFor(() => {
      expect(screen.getByText(/at least 8 characters/i)).toBeInTheDocument();
    });
  });

  it("executes 3-stage Daubert validation wizard", async () => {
    render(<App />);
    await waitFor(() => {
      expect(screen.getByText(/Aegis Virtual USB Witness Media/i)).toBeInTheDocument();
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
      expect(screen.getByText(/Aegis Virtual USB Witness Media/i)).toBeInTheDocument();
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
});
