import { useCallback, useEffect, useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  Download,
  FileCheck2,
  HardDrive,
  Lock,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Unlock,
  UserCheck,
} from "lucide-react";
import { TRANSLATIONS, type Lang } from "./i18n/translations";
import { forensicsApi } from "./services/api";
import type {
  AuditEntry,
  BusType,
  DaubertValidationReport,
  EngineStatus,
  ExaminerProfile,
  MultiHashDigest,
  RawAcquisitionReport,
  StorageDevice,
} from "./types/forensics";

type TabKey = "topology" | "refusals" | "daubert" | "hasher";
type BusFilter = "ALL" | BusType;

function formatBytes(bytes: number): string {
  if (bytes >= 1024 ** 3) return `${(bytes / 1024 ** 3).toFixed(1)} GB`;
  if (bytes >= 1024 ** 2) return `${(bytes / 1024 ** 2).toFixed(1)} MB`;
  if (bytes >= 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${bytes} B`;
}

export default function App() {
  const [lang, setLang] = useState<Lang>("es");
  const t = TRANSLATIONS[lang];

  const [activeTab, setActiveTab] = useState<TabKey>("topology");
  const [busFilter, setBusFilter] = useState<BusFilter>("ALL");
  const [status, setStatus] = useState<EngineStatus | null>(null);
  const [devices, setDevices] = useState<StorageDevice[]>([]);
  const [auditEntries, setAuditEntries] = useState<AuditEntry[]>([]);
  const [daubertReport, setDaubertReport] = useState<DaubertValidationReport | null>(null);
  const [hashTarget, setHashTarget] = useState("/tmp/aegis/virt_usb_evidence.img");
  const [hashDigest, setHashDigest] = useState<MultiHashDigest | null>(null);
  const [rawSource, setRawSource] = useState("/tmp/aegis/virt_usb_evidence.img");
  const [rawDestination, setRawDestination] = useState("/tmp/aegis/acquired_evidence.dd");
  const [rawSectorSize, setRawSectorSize] = useState(512);
  const [rawReport, setRawReport] = useState<RawAcquisitionReport | null>(null);
  const [nowClock, setNowClock] = useState(() => new Date());
  const [bannerError, setBannerError] = useState<string | null>(null);

  // Double-confirmation modal state
  const [authDevice, setAuthDevice] = useState<StorageDevice | null>(null);
  const [authReason, setAuthReason] = useState("");
  const [authToken, setAuthToken] = useState("");
  const [authError, setAuthError] = useState<string | null>(null);

  // Examiner profile modal state
  const [showExaminerModal, setShowExaminerModal] = useState(false);
  const [examinerForm, setExaminerForm] = useState<ExaminerProfile>({
    examiner_name: "Perito Informático Forense",
    badge_or_license: "PER-DFIR-001",
    laboratory: "Laboratorio de Informática Forense Aegis",
    case_number: "EXP-2026-0001",
    evidence_item_id: "IND-001",
    language: "es",
  });

  const refreshAll = useCallback(async () => {
    try {
      const [st, devs, logs] = await Promise.all([
        forensicsApi.getStatus(),
        forensicsApi.scanDevices(),
        forensicsApi.getAuditLog(),
      ]);
      setStatus(st);
      setDevices(devs);
      setAuditEntries(logs);
      setExaminerForm(st.examiner);
      setBannerError(null);
    } catch (err) {
      setBannerError(err instanceof Error ? err.message : String(err));
    }
  }, []);

  useEffect(() => {
    void refreshAll();
    const timer = setInterval(() => setNowClock(new Date()), 1000);
    return () => clearInterval(timer);
  }, [refreshAll]);

  const filteredDevices = devices.filter((d) =>
    busFilter === "ALL" ? true : d.bus_type === busFilter || (busFilter === "VIRTUAL" && d.is_virtual)
  );

  const handleToggleAutoBlock = async () => {
    if (!status) return;
    try {
      await forensicsApi.setAutoBlock(!status.auto_block_new_devices);
      await refreshAll();
    } catch (err) {
      setBannerError(err instanceof Error ? err.message : String(err));
    }
  };

  const handleEmergencyBlockAll = async () => {
    try {
      await forensicsApi.blockAllExternal();
      await refreshAll();
    } catch (err) {
      setBannerError(err instanceof Error ? err.message : String(err));
    }
  };

  const handleBlockDevice = async (deviceId: string) => {
    try {
      await forensicsApi.blockDevice(deviceId);
      await refreshAll();
    } catch (err) {
      setBannerError(err instanceof Error ? err.message : String(err));
    }
  };

  const handleConfirmAuthorize = async () => {
    if (!authDevice) return;
    try {
      setAuthError(null);
      await forensicsApi.authorizeDestination(authDevice.device_id, authReason, authToken);
      setAuthDevice(null);
      setAuthReason("");
      setAuthToken("");
      await refreshAll();
    } catch (err) {
      setAuthError(err instanceof Error ? err.message : String(err));
    }
  };

  const handleRunDaubert = async () => {
    try {
      const rep = await forensicsApi.runDaubertValidation();
      setDaubertReport(rep);
      await refreshAll();
    } catch (err) {
      setBannerError(err instanceof Error ? err.message : String(err));
    }
  };

  const handleComputeHash = async () => {
    try {
      setBannerError(null);
      const digest = await forensicsApi.hashFile(hashTarget);
      setHashDigest(digest);
    } catch (err) {
      setBannerError(err instanceof Error ? err.message : String(err));
    }
  };

  const handleAcquireRaw = async () => {
    try {
      setBannerError(null);
      const report = await forensicsApi.acquireRaw(rawSource, rawDestination, rawSectorSize);
      setRawReport(report);
    } catch (err) {
      setBannerError(err instanceof Error ? err.message : String(err));
    }
  };

  const handleSaveExaminer = async () => {
    try {
      await forensicsApi.setExaminer({ ...examinerForm, language: lang });
      setShowExaminerModal(false);
      await refreshAll();
    } catch (err) {
      setBannerError(err instanceof Error ? err.message : String(err));
    }
  };

  const handleExportJson = (filename: string, payload: unknown) => {
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 flex flex-col">
      {/* Top Forensic Control Bar */}
      <header className="border-b border-slate-800 bg-slate-900/90 px-6 py-4">
        <div className="max-w-7xl mx-auto flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-center gap-3">
            <div className="p-2.5 rounded-lg bg-emerald-500/15 border border-emerald-500/40">
              <ShieldCheck className="w-7 h-7 text-emerald-400" />
            </div>
            <div>
              <h1 className="text-xl font-bold tracking-tight text-white">{t.appTitle}</h1>
              <p className="text-xs text-slate-400">{t.appSubtitle}</p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-3">
            {/* Dual UTC + Local Clock */}
            <div className="px-3 py-1.5 rounded-md bg-slate-950 border border-slate-800 font-mono text-xs">
              <div className="text-emerald-400">UTC: {nowClock.toISOString().replace("T", " ").slice(0, 19)}Z</div>
              <div className="text-slate-400">LOC: {nowClock.toLocaleString()}</div>
            </div>

            {/* Hash-Chain Integrity Badge */}
            <div
              className={`px-3 py-2 rounded-md border text-xs font-semibold flex items-center gap-1.5 ${
                status?.audit_chain_valid !== false
                  ? "bg-emerald-950/60 border-emerald-500/50 text-emerald-300"
                  : "bg-red-950/70 border-red-500 text-red-200 animate-pulse"
              }`}
            >
              <CheckCircle2 className="w-4 h-4" />
              <span>{status?.audit_chain_valid !== false ? t.hashChainIntact : t.hashChainBroken}</span>
            </div>

            {/* Language Switcher */}
            <button
              type="button"
              onClick={() => setLang(lang === "es" ? "en" : "es")}
              className="px-3 py-2 rounded-md bg-slate-800 hover:bg-slate-700 text-xs font-bold border border-slate-700"
              aria-label="Toggle Language"
            >
              {lang === "es" ? "ES / EN" : "EN / ES"}
            </button>

            <button
              type="button"
              onClick={() => setShowExaminerModal(true)}
              className="px-3 py-2 rounded-md bg-slate-800 hover:bg-slate-700 text-xs font-medium border border-slate-700 flex items-center gap-1.5"
            >
              <UserCheck className="w-4 h-4 text-sky-400" />
              {t.examinerBtn}
            </button>
          </div>
        </div>

        {/* Global Protection Controls */}
        <div className="max-w-7xl mx-auto mt-4 pt-3 border-t border-slate-800/80 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-4">
            <label className="flex items-center gap-2.5 cursor-pointer select-none">
              <input
                type="checkbox"
                checked={status?.auto_block_new_devices ?? true}
                onChange={handleToggleAutoBlock}
                className="w-4 h-4 accent-emerald-500"
              />
              <span className="text-sm font-semibold text-slate-200">{t.autoBlockLabel}</span>
            </label>
            <button
              type="button"
              onClick={refreshAll}
              className="px-3 py-1.5 rounded bg-slate-800 hover:bg-slate-700 text-xs flex items-center gap-1.5 border border-slate-700"
            >
              <RefreshCw className="w-3.5 h-3.5" />
              {t.refreshBtn}
            </button>
          </div>

          <button
            type="button"
            onClick={handleEmergencyBlockAll}
            className="px-4 py-2 rounded-md bg-red-600 hover:bg-red-500 text-white text-xs font-bold uppercase tracking-wider flex items-center gap-2 shadow-lg shadow-red-950/50"
          >
            <ShieldAlert className="w-4 h-4" />
            {t.emergencyBlockAll}
          </button>
        </div>
      </header>

      {/* Main Content */}
      <main className="max-w-7xl w-full mx-auto px-6 py-5 flex-1 space-y-5">
        {/* Mandatory SSD Garbage Collection & HPA/DCO Legal Alert */}
        <div className="rounded-lg border border-amber-500/40 bg-amber-950/25 p-3.5 flex items-start gap-3">
          <AlertTriangle className="w-5 h-5 text-amber-400 shrink-0 mt-0.5" />
          <div className="text-xs leading-relaxed">
            <p className="font-bold text-amber-300">{t.ssdGcAlertTitle}</p>
            <p className="text-amber-100/85 mt-0.5">{t.ssdGcAlertBody}</p>
          </div>
        </div>

        {bannerError && (
          <div className="rounded-lg border border-red-500/50 bg-red-950/40 p-3 text-xs text-red-200">
            {bannerError}
          </div>
        )}

        {/* Navigation Tabs */}
        <nav className="flex flex-wrap gap-2 border-b border-slate-800 pb-2">
          {(
            [
              ["topology", t.tabTopology],
              ["refusals", `${t.tabRefusals} (${auditEntries.length})`],
              ["daubert", t.tabDaubert],
              ["hasher", t.tabHasher],
            ] as const
          ).map(([key, label]) => (
            <button
              key={key}
              type="button"
              onClick={() => setActiveTab(key)}
              className={`px-4 py-2 rounded-t-md text-sm font-semibold transition-colors ${
                activeTab === key
                  ? "bg-slate-800 text-emerald-400 border-b-2 border-emerald-400"
                  : "text-slate-400 hover:text-slate-200 hover:bg-slate-900"
              }`}
            >
              {label}
            </button>
          ))}
        </nav>

        {/* TAB 1: Storage Topology Grid */}
        {activeTab === "topology" && (
          <section className="space-y-4">
            <div className="flex flex-wrap items-center gap-2">
              {(["ALL", "USB", "SATA", "NVME", "VIRTUAL"] as BusFilter[]).map((bus) => (
                <button
                  key={bus}
                  type="button"
                  onClick={() => setBusFilter(bus)}
                  className={`px-3 py-1.5 rounded text-xs font-bold border ${
                    busFilter === bus
                      ? "bg-emerald-500/20 border-emerald-400 text-emerald-300"
                      : "bg-slate-900 border-slate-800 text-slate-400 hover:text-slate-200"
                  }`}
                >
                  {bus === "ALL" ? t.filterAll : bus}
                </button>
              ))}
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              {filteredDevices.map((dev) => {
                const isProtected = dev.state === "WRITE_BLOCKED";
                const isRw = dev.state === "AUTHORIZED_DESTINATION";
                const isSys = dev.state === "TRUSTED_SYSTEM";

                return (
                  <div
                    key={dev.device_id}
                    className={`rounded-xl border p-4 bg-slate-900/80 space-y-3 ${
                      isRw
                        ? "border-red-500/80 shadow-md shadow-red-950/40"
                        : isSys
                          ? "border-sky-500/50"
                          : "border-emerald-500/40"
                    }`}
                  >
                    <div className="flex items-start justify-between gap-2">
                      <div className="flex items-center gap-2.5">
                        <HardDrive className="w-5 h-5 text-slate-300" />
                        <div>
                          <h3 className="font-bold text-white text-sm">{dev.model}</h3>
                          <p className="text-xs font-mono text-slate-400">
                            {dev.device_id} · {dev.bus_type} · {formatBytes(dev.size_bytes)}
                          </p>
                        </div>
                      </div>

                      <span
                        className={`px-2.5 py-1 rounded text-[11px] font-bold tracking-wide ${
                          isProtected
                            ? "bg-emerald-500/20 text-emerald-300 border border-emerald-500/50"
                            : isRw
                              ? "bg-red-600/30 text-red-200 border border-red-500 animate-pulse"
                              : "bg-sky-500/20 text-sky-300 border border-sky-500/50"
                        }`}
                      >
                        {isProtected
                          ? t.badgeProtected
                          : isRw
                            ? t.badgeAuthorizedRw
                            : t.badgeTrustedSystem}
                      </span>
                    </div>

                    <div className="grid grid-cols-2 gap-2 text-xs text-slate-400 font-mono bg-slate-950/60 p-2.5 rounded-lg">
                      <div>SN: {dev.serial}</div>
                      <div>Sector: {dev.sector_size} B</div>
                      <div>SSD/Flash: {dev.is_ssd ? "YES (GC Alert)" : "NO"}</div>
                      <div>
                        HPA/DCO:{" "}
                        {dev.hpa_detected || dev.dco_detected ? (
                          <span className="text-amber-400 font-bold">DETECTED</span>
                        ) : (
                          "None"
                        )}
                      </div>
                    </div>

                    {dev.last_authorization_reason && (
                      <div className="text-xs text-red-300 bg-red-950/40 border border-red-500/40 rounded px-2.5 py-1.5">
                        RW Reason: {dev.last_authorization_reason}
                      </div>
                    )}

                    {!isSys && (
                      <div className="flex flex-wrap gap-2 pt-1">
                        {isRw ? (
                          <button
                            type="button"
                            onClick={() => handleBlockDevice(dev.device_id)}
                            className="px-3 py-1.5 rounded bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-bold flex items-center gap-1.5"
                          >
                            <Lock className="w-3.5 h-3.5" />
                            {t.actionEnforceRo}
                          </button>
                        ) : (
                          <button
                            type="button"
                            onClick={() => {
                              setAuthDevice(dev);
                              setAuthReason("");
                              setAuthToken("");
                              setAuthError(null);
                            }}
                            className="px-3 py-1.5 rounded bg-red-900/70 hover:bg-red-800 border border-red-500/60 text-red-100 text-xs font-semibold flex items-center gap-1.5"
                          >
                            <Unlock className="w-3.5 h-3.5" />
                            {t.actionAuthorizeDest}
                          </button>
                        )}
                        <button
                          type="button"
                          onClick={async () => {
                            await forensicsApi.inspectWriteAttempt(dev.device_id);
                            await refreshAll();
                          }}
                          className="px-3 py-1.5 rounded bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-medium border border-slate-700"
                        >
                          {t.actionTestWrite}
                        </button>
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          </section>
        )}

        {/* TAB 2: Live Plain-English Refusal Log */}
        {activeTab === "refusals" && (
          <section className="space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <p className="text-xs text-slate-400">{t.exportPdfDocxNote}</p>
              <button
                type="button"
                onClick={() => handleExportJson("aegis-audit-ledger.json", auditEntries)}
                className="px-3 py-1.5 rounded bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-bold flex items-center gap-1.5"
              >
                <Download className="w-3.5 h-3.5" />
                {t.exportJson}
              </button>
            </div>

            <div className="rounded-xl border border-slate-800 overflow-hidden bg-slate-900/60">
              <table className="w-full text-left text-xs">
                <thead className="bg-slate-900 text-slate-400 uppercase font-mono">
                  <tr>
                    <th className="p-3">#</th>
                    <th className="p-3">UTC / Local</th>
                    <th className="p-3">Device</th>
                    <th className="p-3">Opcode</th>
                    <th className="p-3">Plain-English Forensic Detail</th>
                    <th className="p-3">SHA-256 Chain</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800">
                  {auditEntries.map((entry) => (
                    <tr key={entry.entry_id} className="hover:bg-slate-800/40">
                      <td className="p-3 font-mono text-slate-400">{entry.sequence}</td>
                      <td className="p-3 font-mono">
                        <div className="text-emerald-400">{entry.timestamp.utc}</div>
                        <div className="text-slate-500">{entry.timestamp.local}</div>
                      </td>
                      <td className="p-3 font-mono text-slate-200">{entry.device_id}</td>
                      <td className="p-3 font-mono text-amber-300">
                        {entry.protocol ?? "-"} {entry.opcode_hex ?? ""}
                      </td>
                      <td className="p-3 text-slate-200">
                        {lang === "es" ? entry.summary_es : entry.summary_en}
                      </td>
                      <td className="p-3 font-mono text-slate-500">
                        {entry.entry_hash.slice(0, 14)}…
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        )}

        {/* TAB 3: Interactive 3-Stage Daubert / NIST CFTT Wizard */}
        {activeTab === "daubert" && (
          <section className="space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <h2 className="text-base font-bold text-white flex items-center gap-2">
                <FileCheck2 className="w-5 h-5 text-emerald-400" />
                {t.daubertTitle}
              </h2>
              <div className="flex gap-2">
                <button
                  type="button"
                  onClick={handleRunDaubert}
                  className="px-4 py-2 rounded-md bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-bold"
                >
                  {t.daubertRunBtn}
                </button>
                {daubertReport && (
                  <button
                    type="button"
                    onClick={() => handleExportJson("daubert-validation-report.json", daubertReport)}
                    className="px-3 py-2 rounded-md bg-slate-800 hover:bg-slate-700 text-xs font-bold border border-slate-700"
                  >
                    {t.exportJson}
                  </button>
                )}
              </div>
            </div>

            {daubertReport && (
              <div className="space-y-4">
                <div
                  className={`p-4 rounded-xl border font-bold text-sm ${
                    daubertReport.overall_passed
                      ? "bg-emerald-950/50 border-emerald-500/60 text-emerald-300"
                      : "bg-red-950/60 border-red-500 text-red-200"
                  }`}
                >
                  {daubertReport.overall_passed ? t.daubertPassed : t.daubertFailed} — ID:{" "}
                  {daubertReport.report_id}
                </div>

                <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                  {daubertReport.stages.map((st) => (
                    <div
                      key={st.stage_number}
                      className="rounded-xl border border-slate-800 bg-slate-900/80 p-4 space-y-2"
                    >
                      <div className="flex items-center justify-between">
                        <span className="text-xs font-mono text-emerald-400">
                          STAGE {st.stage_number}
                        </span>
                        <span
                          className={`text-xs font-bold ${
                            st.passed ? "text-emerald-400" : "text-red-400"
                          }`}
                        >
                          {st.passed ? "PASS" : "FAIL"}
                        </span>
                      </div>
                      <h3 className="text-sm font-bold text-white">
                        {lang === "es" ? st.stage_name_es : st.stage_name_en}
                      </h3>
                      <p className="text-xs text-slate-300">
                        {lang === "es" ? st.details_es : st.details_en}
                      </p>
                    </div>
                  ))}
                </div>

                <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 font-mono text-xs space-y-1">
                  <div className="text-slate-400">PRE-TEST SHA-256 : {daubertReport.pre_test_hashes.sha256}</div>
                  <div className="text-emerald-400">POST-TEST SHA-256: {daubertReport.post_test_hashes.sha256}</div>
                  <div className="text-slate-400">PRE-TEST BLAKE3  : {daubertReport.pre_test_hashes.blake3}</div>
                  <div className="text-emerald-400">POST-TEST BLAKE3 : {daubertReport.post_test_hashes.blake3}</div>
                </div>
              </div>
            )}
          </section>
        )}

        {/* TAB 4: Multi-Hash Verifier & Raw Imager */}
        {activeTab === "hasher" && (
          <section className="space-y-4">
            <h2 className="text-base font-bold text-white">{t.hasherTitle}</h2>
            <div className="flex flex-wrap gap-2">
              <input
                type="text"
                value={hashTarget}
                onChange={(e) => setHashTarget(e.target.value)}
                className="flex-1 min-w-[280px] px-3 py-2 rounded bg-slate-900 border border-slate-700 text-xs font-mono text-white"
              />
              <button
                type="button"
                onClick={handleComputeHash}
                className="px-4 py-2 rounded bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-bold"
              >
                {t.computeHashBtn}
              </button>
            </div>

            {hashDigest && (
              <div className="rounded-xl border border-slate-800 bg-slate-900/80 p-4 font-mono text-xs space-y-1.5">
                <div>Bytes : {hashDigest.bytes_processed}</div>
                <div className="text-emerald-300">SHA-256: {hashDigest.sha256}</div>
                <div className="text-sky-300">BLAKE3 : {hashDigest.blake3}</div>
                <div className="text-slate-300">MD5    : {hashDigest.md5}</div>
                <div className="text-slate-300">SHA-1  : {hashDigest.sha1}</div>
              </div>
            )}

            <div className="pt-4 border-t border-slate-800 space-y-3">
              <h3 className="text-sm font-bold text-slate-200">{t.acquireRawBtn}</h3>
              <div className="grid grid-cols-1 md:grid-cols-3 gap-2">
                <input
                  type="text"
                  value={rawSource}
                  onChange={(e) => setRawSource(e.target.value)}
                  aria-label="Raw Source Path"
                  className="px-3 py-2 rounded bg-slate-900 border border-slate-700 text-xs font-mono text-white"
                />
                <input
                  type="text"
                  value={rawDestination}
                  onChange={(e) => setRawDestination(e.target.value)}
                  aria-label="Raw Destination Path"
                  className="px-3 py-2 rounded bg-slate-900 border border-slate-700 text-xs font-mono text-white"
                />
                <div className="flex gap-2">
                  <input
                    type="number"
                    min={512}
                    step={512}
                    value={rawSectorSize}
                    onChange={(e) => setRawSectorSize(Number(e.target.value) || 512)}
                    aria-label="Sector Size"
                    className="w-24 px-3 py-2 rounded bg-slate-900 border border-slate-700 text-xs font-mono text-white"
                  />
                  <button
                    type="button"
                    onClick={handleAcquireRaw}
                    className="flex-1 px-4 py-2 rounded bg-sky-600 hover:bg-sky-500 text-white text-xs font-bold"
                  >
                    {t.acquireRawBtn}
                  </button>
                </div>
              </div>

              {rawReport && (
                <div className="rounded-xl border border-slate-800 bg-slate-900/80 p-4 font-mono text-xs space-y-1.5">
                  <div className={rawReport.verified_match ? "text-emerald-300 font-bold" : "text-red-400 font-bold"}>
                    VERIFIED MATCH: {rawReport.verified_match ? "PASS (100%)" : "FAIL"} · Sectors:{" "}
                    {rawReport.total_sectors} · Bad Sectors: {rawReport.bad_sectors.length}
                  </div>
                  <div>Bytes Copied: {rawReport.bytes_copied}</div>
                  <div className="text-emerald-300">SHA-256: {rawReport.source_hashes.sha256}</div>
                  <div className="text-sky-300">BLAKE3 : {rawReport.source_hashes.blake3}</div>
                </div>
              )}
            </div>
          </section>
        )}
      </main>

      {/* Double-Confirmation Modal for Authorized Destination RW */}
      {authDevice && (
        <div
          className="fixed inset-0 bg-black/75 flex items-center justify-center p-4 z-50"
          role="dialog"
          aria-modal="true"
        >
          <div className="max-w-lg w-full rounded-xl bg-slate-900 border border-red-500/70 p-5 space-y-4">
            <h3 className="text-base font-bold text-red-300">{t.modalAuthTitle}</h3>
            <p className="text-xs text-red-100 bg-red-950/60 border border-red-500/40 p-3 rounded">
              {t.modalAuthWarning}
            </p>
            <div className="space-y-2">
              <label className="block text-xs font-semibold text-slate-300">
                {t.modalReasonLabel}
                <input
                  type="text"
                  value={authReason}
                  onChange={(e) => setAuthReason(e.target.value)}
                  placeholder="Ej: Disco destino limpio para imagen forense EXP-2026-0001"
                  className="mt-1 w-full px-3 py-2 rounded bg-slate-950 border border-slate-700 text-xs text-white"
                />
              </label>
              <label className="block text-xs font-semibold text-slate-300">
                {t.modalTokenLabel}:{" "}
                <code className="text-amber-300">AUTHORIZE-RW-{authDevice.device_id}</code>
                <input
                  type="text"
                  value={authToken}
                  onChange={(e) => setAuthToken(e.target.value)}
                  placeholder={`AUTHORIZE-RW-${authDevice.device_id}`}
                  className="mt-1 w-full px-3 py-2 rounded bg-slate-950 border border-slate-700 text-xs font-mono text-white"
                />
              </label>
            </div>
            {authError && <p className="text-xs text-red-400 font-semibold">{authError}</p>}
            <div className="flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setAuthDevice(null)}
                className="px-3 py-2 rounded bg-slate-800 hover:bg-slate-700 text-xs font-semibold"
              >
                {t.modalCancel}
              </button>
              <button
                type="button"
                onClick={handleConfirmAuthorize}
                className="px-4 py-2 rounded bg-red-600 hover:bg-red-500 text-white text-xs font-bold"
              >
                {t.modalConfirm}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Examiner Profile Modal */}
      {showExaminerModal && (
        <div
          className="fixed inset-0 bg-black/75 flex items-center justify-center p-4 z-50"
          role="dialog"
          aria-modal="true"
        >
          <div className="max-w-md w-full rounded-xl bg-slate-900 border border-slate-700 p-5 space-y-3">
            <h3 className="text-base font-bold text-white">{t.examinerModalTitle}</h3>
            {(
              [
                ["examiner_name", "Nombre del Perito / Examiner"],
                ["badge_or_license", "Matrícula / Badge"],
                ["laboratory", "Laboratorio / Laboratory"],
                ["case_number", "Expediente / Case Number"],
                ["evidence_item_id", "Indicio / Evidence ID"],
              ] as const
            ).map(([field, label]) => (
              <label key={field} className="block text-xs text-slate-300">
                {label}
                <input
                  type="text"
                  value={examinerForm[field]}
                  onChange={(e) =>
                    setExaminerForm((prev) => ({ ...prev, [field]: e.target.value }))
                  }
                  className="mt-1 w-full px-3 py-2 rounded bg-slate-950 border border-slate-700 text-xs text-white"
                />
              </label>
            ))}
            <div className="flex justify-end gap-2 pt-2">
              <button
                type="button"
                onClick={() => setShowExaminerModal(false)}
                className="px-3 py-2 rounded bg-slate-800 text-xs"
              >
                {t.modalCancel}
              </button>
              <button
                type="button"
                onClick={handleSaveExaminer}
                className="px-4 py-2 rounded bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-bold"
              >
                {t.saveProfile}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
