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

  it("toggles between Spanish and English cleanly", () => {
    render(<App />);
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
    fireEvent.click(screen.getByText("Validación Daubert / NIST CFTT"));
    fireEvent.click(screen.getByText("Ejecutar Validación Empírica (Medio Testigo Virtual)"));

    await waitFor(() => {
      expect(
        screen.getByText(/VALIDACIÓN APROBADA — INTEGRIDAD BIT-A-BIT 100%/i)
      ).toBeInTheDocument();
    });
  });
});
