import { useCallback, useEffect, useRef, useState } from "react";
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Cpu,
  Download,
  FileCheck2,
  FlaskConical,
  HardDrive,
  Info,
  Laptop,
  LayoutGrid,
  Lock,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Table2,
  Unlock,
  Usb,
  UserCheck,
} from "lucide-react";
import { TRANSLATIONS, type Lang } from "./i18n/translations";
import { forensicsApi } from "./services/api";
import type {
  AuditEntry,
  BusType,
  DaubertValidationReport,
  DeviceSelfTestReport,
  EngineStatus,
  ExaminerProfile,
  MultiHashDigest,
  RawAcquisitionReport,
  SmartHealthSnapshot,
  StorageDevice,
} from "./types/forensics";

type TabKey = "topology" | "refusals" | "daubert" | "hasher";
type BusFilter = "ALL" | BusType;
type ViewMode = "master-detail" | "cards";

function formatBytes(bytes: number): string {
  if (bytes >= 1024 ** 4) return `${(bytes / 1024 ** 4).toFixed(2)} TB`;
  if (bytes >= 1024 ** 3) return `${(bytes / 1024 ** 3).toFixed(1)} GB`;
  if (bytes >= 1024 ** 2) return `${(bytes / 1024 ** 2).toFixed(1)} MB`;
  if (bytes >= 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${bytes} B`;
}

function cleanErrorMessage(raw: string): string {
  return raw.replace(/^Native HAL error:\s*/i, "").replace(/^Hal error:\s*/i, "").trim();
}

export default function App() {
  const [lang, setLang] = useState<Lang>("es");
  const t = TRANSLATIONS[lang];

  const [activeTab, setActiveTab] = useState<TabKey>("topology");
  const [busFilter, setBusFilter] = useState<BusFilter>("ALL");
  const [viewMode, setViewMode] = useState<ViewMode>("master-detail");
  const [showSimulation, setShowSimulation] = useState(false);
  const [showFullSsdNote, setShowFullSsdNote] = useState(false);
  const [selectedDeviceId, setSelectedDeviceId] = useState<string | null>(null);
  const [selfTestResults, setSelfTestResults] = useState<Record<string, DeviceSelfTestReport>>({});
  const [smartSnapshots, setSmartSnapshots] = useState<Record<string, SmartHealthSnapshot>>({});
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
  const [bannerInfo, setBannerInfo] = useState<string | null>(null);

  // Double-confirmation modal state (1-click reasons + 6-digit OTP PIN)
  const [authDevice, setAuthDevice] = useState<StorageDevice | null>(null);
  const [authReason, setAuthReason] = useState("");
  const [expectedPin, setExpectedPin] = useState("");
  const [pinDigits, setPinDigits] = useState<string[]>(["", "", "", "", "", ""]);
  const [authRememberPolicy, setAuthRememberPolicy] = useState(false);
  const [authError, setAuthError] = useState<string | null>(null);
  const pinInputRefs = useRef<Array<HTMLInputElement | null>>([]);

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

  // Track seen device IDs for live hot-plug detection notices
  const knownDeviceIdsRef = useRef<Set<string> | null>(null);
  const pollingBusyRef = useRef(false);
  const langRef = useRef<Lang>(lang);
  langRef.current = lang;

  const refreshAll = useCallback(async (isBackgroundPoll = false) => {
    if (isBackgroundPoll && pollingBusyRef.current) return;
    pollingBusyRef.current = true;
    try {
      const [st, devs, logs] = await Promise.all([
        forensicsApi.getStatus(),
        forensicsApi.scanDevices(),
        forensicsApi.getAuditLog(),
      ]);

      const currentIds = new Set(devs.map((d) => d.device_id));
      if (knownDeviceIdsRef.current !== null && isBackgroundPoll) {
        const newlyAdded = devs.filter(
          (d) => !d.is_virtual && !knownDeviceIdsRef.current?.has(d.device_id)
        );
        if (newlyAdded.length > 0) {
          const labels = newlyAdded
            .map((d) => `${d.model} (${formatBytes(d.size_bytes)})`)
            .join(", ");
          const prefix = TRANSLATIONS[langRef.current].hotPlugNoticePrefix;
          setBannerInfo(`${prefix}: ${labels}`);
        }
      }
      knownDeviceIdsRef.current = currentIds;

      setStatus(st);
      setDevices(devs);
      setAuditEntries(logs);
      if (!isBackgroundPoll) {
        setExaminerForm(st.examiner);
      }
      setBannerError(null);
    } catch (err) {
      if (!isBackgroundPoll) {
        setBannerError(err instanceof Error ? err.message : String(err));
      }
    } finally {
      pollingBusyRef.current = false;
    }
  }, []);

  useEffect(() => {
    void refreshAll(false);
    const clockTimer = setInterval(() => setNowClock(new Date()), 1000);
    // Automatic hot-plug device detection every 3 seconds while app is running
    const hotPlugTimer = setInterval(() => {
      void refreshAll(true);
    }, 3000);
    return () => {
      clearInterval(clockTimer);
      clearInterval(hotPlugTimer);
    };
  }, [refreshAll]);

  // Separate internal system disk(s), real external hardware, and lab simulation media
  const systemDevices = devices.filter((d) => d.state === "TRUSTED_SYSTEM");
  const virtualDevices = devices.filter((d) => d.is_virtual && d.state !== "TRUSTED_SYSTEM");
  const realExternalDevices = devices.filter(
    (d) => d.state !== "TRUSTED_SYSTEM" && !d.is_virtual
  );
  const visibleExternalDevices = showSimulation
    ? devices.filter((d) => d.state !== "TRUSTED_SYSTEM")
    : realExternalDevices;

  const filteredExternalDevices = visibleExternalDevices.filter((d) =>
    busFilter === "ALL"
      ? true
      : d.bus_type === busFilter || (busFilter === "VIRTUAL" && d.is_virtual)
  );

  const selectedDevice =
    filteredExternalDevices.find((d) => d.device_id === selectedDeviceId) ??
    filteredExternalDevices[0] ??
    null;

  const protectedExternalCount = visibleExternalDevices.filter(
    (d) => d.state === "WRITE_BLOCKED"
  ).length;
  const unprotectedExternalCount = visibleExternalDevices.filter(
    (d) => d.state === "UNPROTECTED"
  ).length;
  const unlockedExternalCount = visibleExternalDevices.filter(
    (d) => d.state === "AUTHORIZED_DESTINATION"
  ).length;

  const virtualDeviceIds = new Set(virtualDevices.map((d) => d.device_id));
  const writesRefusedCount = showSimulation
    ? (status?.writes_refused_count ??
      auditEntries.filter((e) => e.event_type === "COMMAND_REFUSED").length)
    : auditEntries.filter(
        (e) => e.event_type === "COMMAND_REFUSED" && !virtualDeviceIds.has(e.device_id)
      ).length;

  const needsLockCount = unlockedExternalCount + unprotectedExternalCount;
  const autoBlockEnabled = status?.auto_block_new_devices ?? true;

  const detectedSystemMounts = systemDevices
    .map((d) => d.mount_point?.trim())
    .filter((m): m is string => Boolean(m && m.length > 0));
  const systemDiskLabel =
    detectedSystemMounts.length > 0
      ? `${detectedSystemMounts.join(", ")} (${t.systemDiskFallback})`
      : t.systemDiskFallback;
  const autoBlockBannerBody = t.autoBlockBannerActiveBody.replace("{systemDisk}", systemDiskLabel);

  const simCount = virtualDevices.length || 3;
  const simToggleText = t.simToggleLabel.replace("{count}", String(simCount));
  const simBannerBodyText = t.simBannerBody.replace("{count}", String(simCount));

  const isMacPlatform =
    status?.platform === "macos" || status?.driver_health?.platform === "macos";

  const isMacReadOnlyNtfs = (dev: StorageDevice | null): boolean => {
    if (!dev || !isMacPlatform) return false;
    const summary = (dev.partitions_summary ?? "").toLowerCase();
    const mnt = (dev.mount_point ?? "").toLowerCase();
    return summary === "ntfs" || mnt.includes("· ntfs]");
  };

  const joinedPin = pinDigits.join("");
  const isReasonValid = authReason.trim().length >= 8;
  const isPinComplete = joinedPin.length === 6;
  const isTokenMatched =
    authDevice !== null && expectedPin.length === 6 && joinedPin === expectedPin;
  const canConfirmAuth = isReasonValid && isTokenMatched;

  const requestNewPinForDevice = async (deviceId: string) => {
    try {
      const pin = await forensicsApi.issueAuthorizationPin(deviceId);
      setExpectedPin(pin);
      setPinDigits(["", "", "", "", "", ""]);
      setAuthError(null);
      setTimeout(() => {
        pinInputRefs.current[0]?.focus();
      }, 20);
    } catch (err) {
      setAuthError(cleanErrorMessage(err instanceof Error ? err.message : String(err)));
    }
  };

  const openAuthModalForDevice = (dev: StorageDevice) => {
    setAuthDevice(dev);
    setAuthReason("");
    setExpectedPin("");
    setPinDigits(["", "", "", "", "", ""]);
    setAuthRememberPolicy(false);
    setAuthError(null);
    void requestNewPinForDevice(dev.device_id);
  };

  const handlePinDigitChange = (index: number, rawValue: string) => {
    const digitsOnly = rawValue.replace(/\D/g, "");
    if (!digitsOnly) {
      setPinDigits((prev) => {
        const next = [...prev];
        next[index] = "";
        return next;
      });
      return;
    }
    if (digitsOnly.length > 1) {
      // Handle autofill or multi-character input into a single box
      setPinDigits((prev) => {
        const next = [...prev];
        for (let offset = 0; offset < digitsOnly.length && index + offset < 6; offset += 1) {
          next[index + offset] = digitsOnly[offset];
        }
        return next;
      });
      const nextFocus = Math.min(5, index + digitsOnly.length);
      pinInputRefs.current[nextFocus]?.focus();
      return;
    }
    setPinDigits((prev) => {
      const next = [...prev];
      next[index] = digitsOnly;
      return next;
    });
    if (index < 5) {
      pinInputRefs.current[index + 1]?.focus();
    }
  };

  const handlePinKeyDown = (index: number, e: React.KeyboardEvent<HTMLInputElement>) => {
    if (e.key === "Backspace") {
      if (pinDigits[index]) {
        setPinDigits((prev) => {
          const next = [...prev];
          next[index] = "";
          return next;
        });
      } else if (index > 0) {
        setPinDigits((prev) => {
          const next = [...prev];
          next[index - 1] = "";
          return next;
        });
        pinInputRefs.current[index - 1]?.focus();
      }
    } else if (e.key === "ArrowLeft" && index > 0) {
      pinInputRefs.current[index - 1]?.focus();
    } else if (e.key === "ArrowRight" && index < 5) {
      pinInputRefs.current[index + 1]?.focus();
    } else if (e.key === "Enter" && canConfirmAuth) {
      void handleConfirmAuthorize();
    }
  };

  const handlePinPaste = (e: React.ClipboardEvent<HTMLInputElement>) => {
    const pasted = e.clipboardData.getData("text").replace(/\D/g, "").slice(0, 6);
    if (!pasted) return;
    e.preventDefault();
    const next = ["", "", "", "", "", ""];
    for (let i = 0; i < pasted.length; i += 1) {
      next[i] = pasted[i];
    }
    setPinDigits(next);
    pinInputRefs.current[Math.min(5, pasted.length)]?.focus();
  };

  const toggleSimulation = (next: boolean) => {
    setShowSimulation(next);
    if (!next && busFilter === "VIRTUAL") {
      setBusFilter("ALL");
    }
  };

  const getInspectorHumanSummary = (dev: StorageDevice): string => {
    if (dev.state === "WRITE_BLOCKED") return t.inspectorSummaryProtected;
    if (dev.state === "AUTHORIZED_DESTINATION") return t.inspectorSummaryAuthorized;
    if (dev.state === "UNPROTECTED") return t.inspectorSummaryUnprotected;
    return t.inspectorSummaryQuarantined;
  };

  const handleToggleAutoBlock = async () => {
    if (!status) return;
    try {
      await forensicsApi.setAutoBlock(!status.auto_block_new_devices);
      await refreshAll(false);
    } catch (err) {
      setBannerError(err instanceof Error ? err.message : String(err));
    }
  };

  const handleEmergencyBlockAll = async () => {
    try {
      await forensicsApi.blockAllExternal();
      setBannerInfo(t.relockSuccessNotice);
      await refreshAll(false);
    } catch (err) {
      setBannerError(err instanceof Error ? err.message : String(err));
    }
  };

  const handleBlockDevice = async (deviceId: string) => {
    try {
      await forensicsApi.blockDevice(deviceId);
      await refreshAll(false);
    } catch (err) {
      setBannerError(err instanceof Error ? err.message : String(err));
    }
  };

  const handleConfirmAuthorize = async () => {
    if (!authDevice) return;
    try {
      setAuthError(null);
      await forensicsApi.authorizeDestination(
        authDevice.device_id,
        authReason,
        joinedPin,
        authRememberPolicy
      );
      setAuthDevice(null);
      setAuthReason("");
      setExpectedPin("");
      setPinDigits(["", "", "", "", "", ""]);
      setAuthRememberPolicy(false);
      await refreshAll(false);
    } catch (err) {
      setAuthError(cleanErrorMessage(err instanceof Error ? err.message : String(err)));
    }
  };

  const handleSelfTest = async (deviceId: string) => {
    try {
      setBannerError(null);
      const report = await forensicsApi.verifyDeviceWriteBlock(deviceId);
      setSelfTestResults((prev) => ({ ...prev, [deviceId]: report }));
      await refreshAll(false);
    } catch (err) {
      setBannerError(err instanceof Error ? err.message : String(err));
    }
  };

  const handleReadSmart = async (deviceId: string) => {
    try {
      setBannerError(null);
      const snap = await forensicsApi.readDeviceSmart(deviceId);
      setSmartSnapshots((prev) => ({ ...prev, [deviceId]: snap }));
    } catch (err) {
      setBannerError(err instanceof Error ? err.message : String(err));
    }
  };

  const handleRunDaubert = async () => {
    try {
      const rep = await forensicsApi.runDaubertValidation();
      setDaubertReport(rep);
      await refreshAll(false);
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
      await refreshAll(false);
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

  const busFilterOptions: BusFilter[] = showSimulation
    ? ["ALL", "USB", "SATA", "NVME", "VIRTUAL"]
    : ["ALL", "USB", "SATA", "NVME"];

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
              <div className="text-emerald-400">
                UTC: {nowClock.toISOString().replace("T", " ").slice(0, 19)}Z
              </div>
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
              onClick={() => void refreshAll(false)}
              className="px-3 py-1.5 rounded bg-slate-800 hover:bg-slate-700 text-xs flex items-center gap-1.5 border border-slate-700"
            >
              <RefreshCw className="w-3.5 h-3.5" />
              {t.refreshBtn}
            </button>
          </div>

          {needsLockCount > 0 ? (
            <button
              type="button"
              onClick={handleEmergencyBlockAll}
              className="px-4 py-2 rounded-md bg-red-600 hover:bg-red-500 text-white text-xs font-bold uppercase tracking-wider flex items-center gap-2 shadow-lg shadow-red-950/50 animate-pulse"
            >
              <ShieldAlert className="w-4 h-4" />
              {t.emergencyRelockActive} ({needsLockCount})
            </button>
          ) : visibleExternalDevices.length === 0 ? (
            <div className="px-4 py-2 rounded-md bg-slate-800/80 border border-sky-500/40 text-sky-200 text-xs font-semibold flex items-center gap-2 select-none">
              <Usb className="w-4 h-4 text-sky-400" />
              <span>{t.noExternalStatusPill}</span>
            </div>
          ) : (
            <div
              title={t.allProtectedTooltip}
              className="px-4 py-2 rounded-md bg-emerald-950/60 border border-emerald-500/40 text-emerald-300 text-xs font-semibold flex items-center gap-2 select-none"
            >
              <Lock className="w-4 h-4 text-emerald-400" />
              <span>
                {t.allExternalProtected} ({protectedExternalCount}/{visibleExternalDevices.length})
              </span>
            </div>
          )}
        </div>
      </header>

      {/* Main Content */}
      <main className="max-w-7xl w-full mx-auto px-6 py-5 flex-1 space-y-4">
        {/* Primary User-Friendly Protection Policy Banner */}
        <div
          className={`rounded-xl border p-4 flex items-start gap-3.5 ${
            autoBlockEnabled
              ? "border-emerald-500/50 bg-emerald-950/35"
              : "border-red-500/60 bg-red-950/40"
          }`}
        >
          {autoBlockEnabled ? (
            <ShieldCheck className="w-6 h-6 text-emerald-400 shrink-0 mt-0.5" />
          ) : (
            <ShieldAlert className="w-6 h-6 text-red-400 shrink-0 mt-0.5 animate-pulse" />
          )}
          <div className="space-y-1">
            <p
              className={`text-sm font-bold ${
                autoBlockEnabled ? "text-emerald-300" : "text-red-300"
              }`}
            >
              {autoBlockEnabled ? t.autoBlockBannerActiveTitle : t.autoBlockBannerInactiveTitle}
            </p>
            <p className="text-xs leading-relaxed text-slate-200">
              {autoBlockEnabled ? autoBlockBannerBody : t.autoBlockBannerInactiveBody}
            </p>
          </div>
        </div>

        {/* Compact Mandatory SSD Garbage Collection Disclosure (Expandable) */}
        <div className="rounded-lg border border-amber-500/35 bg-amber-950/20 px-3.5 py-2 text-xs">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-amber-100/90">
              <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0" />
              <span>{t.ssdGcCompactSummary}</span>
            </div>
            <button
              type="button"
              onClick={() => setShowFullSsdNote((prev) => !prev)}
              className="text-amber-300 hover:text-amber-200 font-semibold flex items-center gap-1 shrink-0 underline underline-offset-2"
            >
              <span>{showFullSsdNote ? t.ssdGcCollapseBtn : t.ssdGcExpandBtn}</span>
              {showFullSsdNote ? (
                <ChevronUp className="w-3.5 h-3.5" />
              ) : (
                <ChevronDown className="w-3.5 h-3.5" />
              )}
            </button>
          </div>
          {showFullSsdNote && (
            <div className="mt-2 pt-2 border-t border-amber-500/25 text-amber-100/85 leading-relaxed">
              <span className="font-bold text-amber-300">{t.ssdGcAlertTitle}: </span>
              {t.ssdGcAlertBody}
            </div>
          )}
        </div>

        {bannerInfo && (
          <div className="rounded-lg border border-emerald-500/40 bg-emerald-950/35 p-3 text-xs text-emerald-200 flex items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
              <span>{bannerInfo}</span>
            </div>
            <button
              type="button"
              onClick={() => setBannerInfo(null)}
              className="text-emerald-300/80 hover:text-white text-xs font-bold px-1.5"
            >
              ✕
            </button>
          </div>
        )}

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

        {/* TAB 1: Connected Devices (Real Hardware First + Optional Lab Simulation + Dedicated System Disk Card) */}
        {activeTab === "topology" && (
          <section className="space-y-4">
            {/* Intuitive 4-Card Quick-Glance Status Summary */}
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
              <div className="rounded-lg border border-sky-500/40 bg-sky-950/25 px-4 py-3 flex items-center justify-between">
                <div>
                  <div className="text-xs font-bold text-sky-300">{t.summarySystemTitle}</div>
                  <div className="text-[11px] text-slate-400 mt-0.5">{t.summarySystemDesc}</div>
                </div>
                <span className="text-2xl font-extrabold font-mono text-sky-300">
                  {systemDevices.length}
                </span>
              </div>
              <div className="rounded-lg border border-emerald-500/40 bg-emerald-950/25 px-4 py-3 flex items-center justify-between">
                <div>
                  <div className="text-xs font-bold text-emerald-300">{t.summaryProtectedTitle}</div>
                  <div className="text-[11px] text-slate-400 mt-0.5">{t.summaryProtectedDesc}</div>
                </div>
                <span className="text-2xl font-extrabold font-mono text-emerald-300">
                  {protectedExternalCount}
                </span>
              </div>
              <div
                className={`rounded-lg border px-4 py-3 flex items-center justify-between ${
                  unlockedExternalCount > 0
                    ? "border-red-500/70 bg-red-950/35"
                    : "border-slate-800 bg-slate-900/60"
                }`}
              >
                <div>
                  <div
                    className={`text-xs font-bold ${
                      unlockedExternalCount > 0 ? "text-red-300" : "text-slate-300"
                    }`}
                  >
                    {t.summaryUnlockedTitle}
                  </div>
                  <div className="text-[11px] text-slate-400 mt-0.5">{t.summaryUnlockedDesc}</div>
                </div>
                <span
                  className={`text-2xl font-extrabold font-mono ${
                    unlockedExternalCount > 0 ? "text-red-300" : "text-slate-400"
                  }`}
                >
                  {unlockedExternalCount}
                </span>
              </div>
              <div className="rounded-lg border border-amber-500/40 bg-amber-950/20 px-4 py-3 flex items-center justify-between">
                <div>
                  <div className="text-xs font-bold text-amber-300">{t.summaryRefusedTitle}</div>
                  <div className="text-[11px] text-slate-400 mt-0.5">{t.summaryRefusedDesc}</div>
                </div>
                <span className="text-2xl font-extrabold font-mono text-amber-300">
                  {writesRefusedCount}
                </span>
              </div>
            </div>

            {/* Toolbar: Bus Filters + Simulation Mode Toggle Pill + View Switcher */}
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-2">
                {visibleExternalDevices.length > 0 &&
                  busFilterOptions.map((bus) => (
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

                {/* Clear Lab Simulation Toggle Pill */}
                <button
                  type="button"
                  onClick={() => toggleSimulation(!showSimulation)}
                  aria-pressed={showSimulation}
                  className={`px-3 py-1.5 rounded-full text-xs font-semibold border flex items-center gap-1.5 transition-colors ${
                    showSimulation
                      ? "bg-indigo-500/25 border-indigo-400 text-indigo-200"
                      : "bg-slate-900 border-slate-700 text-slate-300 hover:border-indigo-400/60 hover:text-indigo-200"
                  }`}
                >
                  <FlaskConical className="w-3.5 h-3.5" />
                  <span>{simToggleText}</span>
                </button>
              </div>

              {visibleExternalDevices.length > 0 && (
                <div className="flex items-center gap-1 rounded-md bg-slate-900 border border-slate-800 p-0.5">
                  <button
                    type="button"
                    onClick={() => setViewMode("master-detail")}
                    className={`px-2.5 py-1 rounded text-xs font-semibold flex items-center gap-1.5 ${
                      viewMode === "master-detail"
                        ? "bg-slate-800 text-emerald-300"
                        : "text-slate-400 hover:text-slate-200"
                    }`}
                  >
                    <Table2 className="w-3.5 h-3.5" />
                    {t.viewMasterDetail}
                  </button>
                  <button
                    type="button"
                    onClick={() => setViewMode("cards")}
                    className={`px-2.5 py-1 rounded text-xs font-semibold flex items-center gap-1.5 ${
                      viewMode === "cards"
                        ? "bg-slate-800 text-emerald-300"
                        : "text-slate-400 hover:text-slate-200"
                    }`}
                  >
                    <LayoutGrid className="w-3.5 h-3.5" />
                    {t.viewCards}
                  </button>
                </div>
              )}
            </div>

            {/* Active Lab Simulation Banner */}
            {showSimulation && (
              <div className="rounded-xl border border-indigo-400/50 bg-indigo-950/40 px-4 py-3 flex flex-wrap items-center justify-between gap-3">
                <div className="flex items-start gap-2.5 text-xs">
                  <FlaskConical className="w-4 h-4 text-indigo-300 shrink-0 mt-0.5" />
                  <div className="space-y-0.5">
                    <div className="font-bold text-indigo-200">{t.simBannerTitle}</div>
                    <p className="text-indigo-100/85 leading-relaxed">{simBannerBodyText}</p>
                  </div>
                </div>
                <button
                  type="button"
                  onClick={() => toggleSimulation(false)}
                  className="px-3 py-1.5 rounded-md bg-indigo-900/80 hover:bg-indigo-800 border border-indigo-400/50 text-indigo-100 text-xs font-bold shrink-0"
                >
                  {t.simHideBtn}
                </button>
              </div>
            )}

            {/* External Devices Section: Empty State OR Active External Devices */}
            {visibleExternalDevices.length === 0 ? (
              <div className="rounded-xl border border-slate-800 bg-slate-900/75 p-6 text-center space-y-5">
                <div className="mx-auto w-12 h-12 rounded-full bg-sky-500/15 border border-sky-500/40 flex items-center justify-center">
                  <Usb className="w-6 h-6 text-sky-400" />
                </div>
                <div className="space-y-1.5 max-w-xl mx-auto">
                  <h2 className="text-lg font-bold text-white">{t.emptyStateTitle}</h2>
                  <p className="text-xs text-slate-400 leading-relaxed">{t.emptyStateSubtitle}</p>
                </div>

                <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-left max-w-4xl mx-auto">
                  <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-4 space-y-1">
                    <div className="text-xs font-bold text-sky-300">{t.emptyStep1Title}</div>
                    <p className="text-xs text-slate-400 leading-relaxed">{t.emptyStep1Desc}</p>
                  </div>
                  <div className="rounded-lg border border-emerald-500/30 bg-emerald-950/20 p-4 space-y-1">
                    <div className="text-xs font-bold text-emerald-300">{t.emptyStep2Title}</div>
                    <p className="text-xs text-slate-400 leading-relaxed">{t.emptyStep2Desc}</p>
                  </div>
                  <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-4 space-y-1">
                    <div className="text-xs font-bold text-amber-300">{t.emptyStep3Title}</div>
                    <p className="text-xs text-slate-400 leading-relaxed">{t.emptyStep3Desc}</p>
                  </div>
                </div>

                <div>
                  <button
                    type="button"
                    onClick={() => toggleSimulation(true)}
                    className="px-4 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 border border-indigo-400/50 text-indigo-200 text-xs font-semibold inline-flex items-center gap-2 transition-colors"
                  >
                    <FlaskConical className="w-4 h-4 text-indigo-300" />
                    <span>{t.emptyTrySimBtn}</span>
                  </button>
                </div>
              </div>
            ) : (
              <>
                <div className="rounded-lg border border-slate-800 bg-slate-900/60 px-3.5 py-2.5 flex items-center gap-2.5 text-xs text-slate-300">
                  <Info className="w-4 h-4 text-sky-400 shrink-0" />
                  <span>{t.topologyHint}</span>
                </div>

                {viewMode === "master-detail" ? (
                  <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 items-start">
                    {/* Master High-Density Table (External Devices Only) */}
                    <div className="lg:col-span-7 rounded-xl border border-slate-800 overflow-hidden bg-slate-900/70">
                      <table className="w-full text-left text-xs">
                        <thead className="bg-slate-900 text-slate-400 uppercase font-mono text-[11px]">
                          <tr>
                            <th className="p-3">{t.colDevice}</th>
                            <th className="p-3">{t.colBus}</th>
                            <th className="p-3">{t.colCapacity}</th>
                            <th className="p-3">{t.colStatus}</th>
                            <th className="p-3">{t.colActions}</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-slate-800">
                          {filteredExternalDevices.map((dev) => {
                            const isProtected = dev.state === "WRITE_BLOCKED";
                            const isUnprotected = dev.state === "UNPROTECTED";
                            const isRw = dev.state === "AUTHORIZED_DESTINATION";
                            const isSelected = selectedDevice?.device_id === dev.device_id;

                            return (
                              <tr
                                key={dev.device_id}
                                onClick={() => setSelectedDeviceId(dev.device_id)}
                                className={`cursor-pointer transition-colors ${
                                  isSelected ? "bg-slate-800/80" : "hover:bg-slate-800/40"
                                }`}
                              >
                                <td className="p-3">
                                  <div className="flex items-center gap-1.5 flex-wrap">
                                    <span className="font-bold text-white">{dev.model}</span>
                                    {dev.is_virtual && (
                                      <span className="px-1.5 py-0.5 rounded bg-indigo-500/20 border border-indigo-400/40 text-indigo-200 text-[9px] font-bold">
                                        {t.simBadge}
                                      </span>
                                    )}
                                  </div>
                                  <div className="font-mono text-[11px] text-slate-400">
                                    {dev.device_id}
                                    {dev.mount_point ? ` · ${dev.mount_point}` : ""}
                                  </div>
                                </td>
                                <td className="p-3 font-mono text-slate-300">{dev.bus_type}</td>
                                <td className="p-3 font-mono text-slate-200 whitespace-nowrap">
                                  {formatBytes(dev.size_bytes)}
                                </td>
                                <td className="p-3">
                                  <span
                                    className={`inline-block px-2 py-0.5 rounded text-[10px] font-bold tracking-wide ${
                                      isProtected
                                        ? "bg-emerald-500/20 text-emerald-300 border border-emerald-500/50"
                                        : isUnprotected
                                          ? "bg-red-600/35 text-red-100 border border-red-500"
                                          : isRw
                                            ? "bg-red-600/30 text-red-200 border border-red-500"
                                            : "bg-amber-500/20 text-amber-300 border border-amber-500/50"
                                    }`}
                                  >
                                    {isProtected
                                      ? t.badgeProtected
                                      : isUnprotected
                                        ? t.badgeUnprotected
                                        : isRw
                                          ? t.badgeAuthorizedRw
                                          : t.badgeQuarantined}
                                  </span>
                                </td>
                                <td className="p-3">
                                  {isRw || isUnprotected ? (
                                    <button
                                      type="button"
                                      onClick={(e) => {
                                        e.stopPropagation();
                                        void handleBlockDevice(dev.device_id);
                                      }}
                                      className="px-2.5 py-1 rounded bg-emerald-600 hover:bg-emerald-500 text-white text-[11px] font-bold flex items-center gap-1"
                                    >
                                      <Lock className="w-3 h-3" />
                                      {t.actionEnforceRo}
                                    </button>
                                  ) : (
                                    <button
                                      type="button"
                                      onClick={(e) => {
                                        e.stopPropagation();
                                        setSelectedDeviceId(dev.device_id);
                                        openAuthModalForDevice(dev);
                                      }}
                                      className="px-2.5 py-1 rounded bg-red-900/70 hover:bg-red-800 border border-red-500/60 text-red-100 text-[11px] font-semibold flex items-center gap-1"
                                    >
                                      <Unlock className="w-3 h-3" />
                                      {t.actionAuthorizeDest}
                                    </button>
                                  )}
                                </td>
                              </tr>
                            );
                          })}
                        </tbody>
                      </table>
                    </div>

                    {/* Right-Hand Forensic Device Inspector */}
                    <aside className="lg:col-span-5 rounded-xl border border-slate-800 bg-slate-900/85 p-4 space-y-3">
                      <div className="flex items-center justify-between border-b border-slate-800 pb-2.5">
                        <h3 className="text-xs font-bold uppercase tracking-wider text-slate-300 flex items-center gap-1.5">
                          <Cpu className="w-4 h-4 text-emerald-400" />
                          {t.inspectorTitle}
                        </h3>
                        {selectedDevice?.policy_remembered && (
                          <span className="px-2 py-0.5 rounded bg-amber-500/20 border border-amber-500/50 text-amber-300 text-[10px] font-bold">
                            {t.inspectorRememberedBadge}
                          </span>
                        )}
                      </div>

                      {!selectedDevice ? (
                        <p className="text-xs text-slate-400">{t.inspectorSelectHint}</p>
                      ) : (
                        (() => {
                          const dev = selectedDevice;
                          const selfTest = selfTestResults[dev.device_id];
                          const smart = smartSnapshots[dev.device_id];
                          const hpaLabel =
                            dev.hpa_dco_status ||
                            (dev.hpa_detected || dev.dco_detected ? "DETECTED" : "UNVERIFIED");
                          const isProtected = dev.state === "WRITE_BLOCKED";

                          return (
                            <div className="space-y-3">
                              <div>
                                <div className="text-sm font-bold text-white flex items-center gap-2 flex-wrap">
                                  <span>{dev.model}</span>
                                  {dev.is_virtual && (
                                    <span className="px-1.5 py-0.5 rounded bg-indigo-500/20 border border-indigo-400/40 text-indigo-200 text-[10px] font-bold">
                                      {t.simBadge}
                                    </span>
                                  )}
                                </div>
                                <div className="text-xs font-mono text-slate-400">
                                  {dev.device_path} · {dev.bus_type} · {formatBytes(dev.size_bytes)}
                                </div>
                              </div>

                              {/* Plain-Language 1-Sentence Human Summary */}
                              <div
                                className={`rounded-lg border px-3 py-2 text-xs leading-relaxed ${
                                  isProtected
                                    ? "border-emerald-500/35 bg-emerald-950/30 text-emerald-100"
                                    : "border-red-500/45 bg-red-950/35 text-red-100"
                                }`}
                              >
                                {getInspectorHumanSummary(dev)}
                              </div>

                              <div className="grid grid-cols-2 gap-x-3 gap-y-1.5 text-xs font-mono bg-slate-950/70 p-3 rounded-lg text-slate-400">
                                <div className="col-span-2 truncate" title={dev.hardware_identity}>
                                  {t.inspectorIdentity}:{" "}
                                  <span className="text-emerald-300">
                                    {dev.hardware_identity || `EPHEMERAL:${dev.device_id}`}
                                  </span>
                                </div>
                                <div className="truncate">
                                  {t.fieldVendor}:{" "}
                                  <span className="text-slate-200">
                                    {dev.vendor || t.fieldUnknown}
                                  </span>
                                </div>
                                <div className="truncate">
                                  {t.fieldFirmware}:{" "}
                                  <span className="text-slate-200">
                                    {dev.firmware_revision || t.fieldUnknown}
                                  </span>
                                </div>
                                <div className="col-span-2 truncate" title={dev.serial}>
                                  SN: <span className="text-slate-200">{dev.serial}</span>
                                </div>
                                <div className="col-span-2">
                                  {t.inspectorSectors}:{" "}
                                  <span className="text-slate-200">
                                    {dev.sector_size} B / {dev.physical_sector_size || dev.sector_size} B
                                    {dev.sector_alignment ? ` (${dev.sector_alignment})` : ""}
                                  </span>
                                </div>
                                <div className="col-span-2 truncate" title={dev.partitions_summary}>
                                  {t.inspectorPartitions}:{" "}
                                  <span className="text-slate-200">
                                    {dev.partition_style || "RAW"} ({dev.partition_count ?? 0})
                                    {dev.partitions_summary ? ` — ${dev.partitions_summary}` : ""}
                                  </span>
                                </div>
                                <div className="col-span-2 truncate">
                                  {t.inspectorBridge}:{" "}
                                  <span className="text-slate-200">
                                    {dev.bridge_type || dev.bus_type}
                                  </span>
                                </div>
                                <div>
                                  HPA/DCO:{" "}
                                  <span
                                    className={
                                      dev.hpa_detected || dev.dco_detected
                                        ? "text-amber-400 font-bold"
                                        : hpaLabel === "UNKNOWN_USB_BRIDGE"
                                          ? "text-amber-300"
                                          : "text-slate-200"
                                    }
                                  >
                                    {hpaLabel}
                                  </span>
                                </div>
                                <div>
                                  {t.inspectorKernelFilter}:{" "}
                                  <span
                                    className={
                                      dev.kernel_filter_active ? "text-emerald-300" : "text-slate-400"
                                    }
                                  >
                                    {dev.kernel_filter_active ? "ACTIVE" : "USER_HAL"}
                                  </span>
                                </div>
                              </div>

                              {isMacReadOnlyNtfs(dev) && (
                                <div className="text-xs text-amber-200 bg-amber-950/40 border border-amber-500/50 rounded px-3 py-2 space-y-0.5">
                                  <div className="font-bold text-amber-300">{t.macNtfsNoticeTitle}</div>
                                  <div>{t.macNtfsNoticeBody}</div>
                                </div>
                              )}

                              {dev.enforcement_error && (
                                <div className="text-xs text-red-200 bg-red-950/60 border border-red-500/60 rounded px-2.5 py-1.5 font-medium">
                                  {cleanErrorMessage(dev.enforcement_error)}
                                </div>
                              )}

                              {dev.last_authorization_reason && (
                                <div className="text-xs text-red-300 bg-red-950/40 border border-red-500/40 rounded px-2.5 py-1.5">
                                  RW Reason: {dev.last_authorization_reason}
                                </div>
                              )}

                              {/* Live Forensic Diagnostic Actions */}
                              <div className="flex flex-wrap gap-2">
                                <button
                                  type="button"
                                  onClick={() => void handleSelfTest(dev.device_id)}
                                  className="px-3 py-1.5 rounded bg-emerald-700/80 hover:bg-emerald-600 text-white text-xs font-semibold flex items-center gap-1.5"
                                >
                                  <ShieldCheck className="w-3.5 h-3.5" />
                                  {t.actionSelfTest}
                                </button>
                                <button
                                  type="button"
                                  onClick={() => void handleReadSmart(dev.device_id)}
                                  className="px-3 py-1.5 rounded bg-sky-900/70 hover:bg-sky-800 border border-sky-500/50 text-sky-100 text-xs font-semibold flex items-center gap-1.5"
                                >
                                  <Activity className="w-3.5 h-3.5" />
                                  {t.actionReadSmart}
                                </button>
                                <button
                                  type="button"
                                  onClick={async () => {
                                    await forensicsApi.inspectWriteAttempt(dev.device_id);
                                    await refreshAll(false);
                                  }}
                                  className="px-3 py-1.5 rounded bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-medium border border-slate-700"
                                >
                                  {t.actionTestWrite}
                                </button>
                              </div>

                              {selfTest && (
                                <div
                                  className={`rounded-lg border p-3 text-xs space-y-1 ${
                                    selfTest.passed
                                      ? "border-emerald-500/50 bg-emerald-950/35 text-emerald-200"
                                      : "border-red-500/60 bg-red-950/40 text-red-200"
                                  }`}
                                >
                                  <div className="font-bold">
                                    {selfTest.passed ? t.selfTestPassBadge : t.selfTestFailBadge}
                                  </div>
                                  <div>{lang === "es" ? selfTest.detail_es : selfTest.detail_en}</div>
                                  {selfTest.lba0_hex_preview && (
                                    <div className="font-mono text-[11px] text-slate-300 truncate">
                                      LBA 0: {selfTest.lba0_hex_preview}
                                    </div>
                                  )}
                                </div>
                              )}

                              {smart && (
                                <div className="rounded-lg border border-sky-500/40 bg-sky-950/25 p-3 text-xs space-y-1 text-sky-100">
                                  <div className="font-bold flex items-center justify-between">
                                    <span>SMART: {smart.health_status}</span>
                                    {smart.temperature_celsius !== null && (
                                      <span className="font-mono">
                                        {t.smartTempLabel}: {smart.temperature_celsius}°C
                                      </span>
                                    )}
                                  </div>
                                  <div className="text-slate-300">
                                    {lang === "es" ? smart.detail_es : smart.detail_en}
                                  </div>
                                </div>
                              )}
                            </div>
                          );
                        })()
                      )}
                    </aside>
                  </div>
                ) : (
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                    {filteredExternalDevices.map((dev) => {
                      const isProtected = dev.state === "WRITE_BLOCKED";
                      const isUnprotected = dev.state === "UNPROTECTED";
                      const isRw = dev.state === "AUTHORIZED_DESTINATION";

                      return (
                        <div
                          key={dev.device_id}
                          className={`rounded-xl border p-4 bg-slate-900/80 space-y-3 ${
                            isRw || isUnprotected
                              ? "border-red-500/80 shadow-md shadow-red-950/40"
                              : "border-emerald-500/40"
                          }`}
                        >
                          <div className="flex items-start justify-between gap-2">
                            <div className="flex items-center gap-2.5">
                              <HardDrive className="w-5 h-5 text-slate-300 shrink-0" />
                              <div>
                                <h3 className="font-bold text-white text-sm flex items-center gap-1.5 flex-wrap">
                                  <span>{dev.model}</span>
                                  {dev.is_virtual && (
                                    <span className="px-1.5 py-0.5 rounded bg-indigo-500/20 border border-indigo-400/40 text-indigo-200 text-[9px] font-bold">
                                      {t.simBadge}
                                    </span>
                                  )}
                                </h3>
                                <p className="text-xs font-mono text-slate-400">
                                  {dev.device_id} · {dev.bus_type} ·{" "}
                                  <span className="text-slate-200 font-semibold">
                                    {formatBytes(dev.size_bytes)}
                                  </span>
                                </p>
                              </div>
                            </div>

                            <span
                              className={`px-2.5 py-1 rounded text-[11px] font-bold tracking-wide shrink-0 ${
                                isProtected
                                  ? "bg-emerald-500/20 text-emerald-300 border border-emerald-500/50"
                                  : isUnprotected
                                    ? "bg-red-600/35 text-red-100 border border-red-500 animate-pulse"
                                    : isRw
                                      ? "bg-red-600/30 text-red-200 border border-red-500 animate-pulse"
                                      : "bg-amber-500/20 text-amber-300 border border-amber-500/50"
                              }`}
                            >
                              {isProtected
                                ? t.badgeProtected
                                : isUnprotected
                                  ? t.badgeUnprotected
                                  : isRw
                                    ? t.badgeAuthorizedRw
                                    : t.badgeQuarantined}
                            </span>
                          </div>

                          <div className="grid grid-cols-2 gap-x-3 gap-y-1.5 text-xs text-slate-400 font-mono bg-slate-950/60 p-2.5 rounded-lg">
                            <div className="truncate" title={dev.vendor || t.fieldUnknown}>
                              {t.fieldVendor}:{" "}
                              <span className="text-slate-200">{dev.vendor || t.fieldUnknown}</span>
                            </div>
                            <div>
                              {t.fieldCapacity}:{" "}
                              <span className="text-slate-200">{formatBytes(dev.size_bytes)}</span>
                            </div>
                            <div className="truncate" title={dev.serial}>
                              SN: <span className="text-slate-200">{dev.serial}</span>
                            </div>
                            <div>
                              Sector:{" "}
                              <span className="text-slate-200">
                                {dev.sector_size} B{" "}
                                {dev.sector_alignment ? `(${dev.sector_alignment})` : ""}
                              </span>
                            </div>
                            <div className="truncate" title={dev.firmware_revision || t.fieldUnknown}>
                              {t.fieldFirmware}:{" "}
                              <span className="text-slate-200">
                                {dev.firmware_revision || t.fieldUnknown}
                              </span>
                            </div>
                            <div className="truncate" title={dev.mount_point || t.fieldUnknown}>
                              {t.fieldMount}:{" "}
                              <span className="text-slate-200">{dev.mount_point || "—"}</span>
                            </div>
                            <div>
                              SSD/Flash:{" "}
                              <span className={dev.is_ssd ? "text-amber-300" : "text-slate-200"}>
                                {dev.is_ssd ? "YES (GC Alert)" : "NO"}
                              </span>
                            </div>
                            <div>
                              HPA/DCO:{" "}
                              <span
                                className={
                                  dev.hpa_detected || dev.dco_detected
                                    ? "text-amber-400 font-bold"
                                    : "text-slate-200"
                                }
                              >
                                {dev.hpa_dco_status ||
                                  (dev.hpa_detected || dev.dco_detected ? "DETECTED" : "UNVERIFIED")}
                              </span>
                            </div>
                          </div>

                          {dev.enforcement_error && (
                            <div className="text-xs text-red-200 bg-red-950/60 border border-red-500/60 rounded px-2.5 py-1.5 font-medium">
                              {dev.enforcement_error}
                            </div>
                          )}

                          {dev.last_authorization_reason && (
                            <div className="text-xs text-red-300 bg-red-950/40 border border-red-500/40 rounded px-2.5 py-1.5">
                              RW Reason: {dev.last_authorization_reason}
                            </div>
                          )}

                          <div className="flex flex-wrap gap-2 pt-1">
                            {isRw || isUnprotected ? (
                              <button
                                type="button"
                                onClick={() => void handleBlockDevice(dev.device_id)}
                                className="px-3 py-1.5 rounded bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-bold flex items-center gap-1.5"
                              >
                                <Lock className="w-3.5 h-3.5" />
                                {t.actionEnforceRo}
                              </button>
                            ) : (
                              <button
                                type="button"
                                onClick={() => openAuthModalForDevice(dev)}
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
                                await refreshAll(false);
                              }}
                              className="px-3 py-1.5 rounded bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-medium border border-slate-700"
                            >
                              {t.actionTestWrite}
                            </button>
                          </div>
                        </div>
                      );
                    })}
                  </div>
                )}
              </>
            )}

            {/* Dedicated Calm Section for This Computer's Internal System Disk */}
            {systemDevices.length > 0 && (
              <div className="rounded-xl border border-sky-500/30 bg-slate-900/60 p-4 space-y-3">
                <div className="flex items-start gap-2.5">
                  <Laptop className="w-5 h-5 text-sky-400 shrink-0 mt-0.5" />
                  <div className="space-y-0.5">
                    <h2 className="text-sm font-bold text-slate-100">{t.systemSectionTitle}</h2>
                    <p className="text-xs text-slate-400 leading-relaxed">{t.systemSectionDesc}</p>
                  </div>
                </div>

                <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                  {systemDevices.map((sys) => (
                    <div
                      key={sys.device_id}
                      className="rounded-lg border border-slate-800 bg-slate-950/60 px-4 py-3 flex flex-wrap items-center justify-between gap-3"
                    >
                      <div className="space-y-0.5">
                        <div className="text-sm font-bold text-white">{sys.model}</div>
                        <div className="text-xs font-mono text-slate-400">
                          {sys.device_id}
                          {sys.mount_point ? ` · ${sys.mount_point}` : ""} · {sys.bus_type} ·{" "}
                          {formatBytes(sys.size_bytes)}
                        </div>
                      </div>
                      <span className="px-2.5 py-1 rounded bg-sky-500/15 border border-sky-500/40 text-sky-300 text-[10px] font-bold tracking-wide">
                        {t.badgeComputerDisk}
                      </span>
                    </div>
                  ))}
                </div>
              </div>
            )}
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
                  <div className="text-slate-400">
                    PRE-TEST SHA-256 : {daubertReport.pre_test_hashes.sha256}
                  </div>
                  <div className="text-emerald-400">
                    POST-TEST SHA-256: {daubertReport.post_test_hashes.sha256}
                  </div>
                  <div className="text-slate-400">
                    PRE-TEST BLAKE3 : {daubertReport.pre_test_hashes.blake3}
                  </div>
                  <div className="text-emerald-400">
                    POST-TEST BLAKE3 : {daubertReport.post_test_hashes.blake3}
                  </div>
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
                <div className="text-slate-300">MD5 : {hashDigest.md5}</div>
                <div className="text-slate-300">SHA-1 : {hashDigest.sha1}</div>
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
                  <div
                    className={
                      rawReport.verified_match ? "text-emerald-300 font-bold" : "text-red-400 font-bold"
                    }
                  >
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

      {/* Guided 2-Step Double-Confirmation Modal for Allowing Writes */}
      {authDevice && (
        <div
          className="fixed inset-0 bg-black/75 flex items-center justify-center p-4 z-50"
          role="dialog"
          aria-modal="true"
        >
          <div className="max-w-lg w-full rounded-xl bg-slate-900 border border-red-500/70 p-5 space-y-4">
            <h3 className="text-base font-bold text-red-300">{t.modalAuthTitle}</h3>

            {/* Target Device Verification Box */}
            <div className="rounded-lg bg-slate-950 border border-slate-800 p-3 text-xs space-y-1">
              <div className="text-slate-400 uppercase font-semibold text-[10px] tracking-wider">
                {t.modalTargetDeviceLabel}
              </div>
              <div className="text-white font-bold text-sm">{authDevice.model}</div>
              <div className="font-mono text-slate-300">
                {authDevice.vendor ? `${authDevice.vendor} · ` : ""}
                {authDevice.device_id} · {authDevice.bus_type} · {formatBytes(authDevice.size_bytes)} · SN:{" "}
                {authDevice.serial}
              </div>
            </div>

            <p className="text-xs text-red-100 bg-red-950/60 border border-red-500/40 p-3 rounded">
              {t.modalAuthWarning}
            </p>

            {isMacReadOnlyNtfs(authDevice) && (
              <div className="rounded-lg border border-amber-500/50 bg-amber-950/40 p-3 text-xs text-amber-100 space-y-1">
                <div className="font-bold text-amber-300">{t.macNtfsNoticeTitle}</div>
                <p className="leading-relaxed">{t.macNtfsNoticeBody}</p>
              </div>
            )}

            {/* Step 1: 1-Click Quick Reasons + Custom Justification */}
            <div className="space-y-2">
              <div className="text-xs font-bold text-slate-200">{t.modalStep1Title}</div>
              <div className="flex flex-wrap gap-1.5">
                {(
                  [
                    [t.modalQuickReason1Label, t.modalQuickReason1Value],
                    [t.modalQuickReason2Label, t.modalQuickReason2Value],
                    [t.modalQuickReason3Label, t.modalQuickReason3Value],
                  ] as const
                ).map(([chipLabel, chipVal]) => {
                  const selected = authReason.trim() === chipVal;
                  return (
                    <button
                      key={chipLabel}
                      type="button"
                      onClick={() => setAuthReason(chipVal)}
                      className={`px-2.5 py-1.5 rounded-md text-[11px] font-semibold border transition-colors ${
                        selected
                          ? "bg-emerald-500/20 border-emerald-400 text-emerald-200"
                          : "bg-slate-950 border-slate-700 text-slate-300 hover:border-sky-400 hover:text-white"
                      }`}
                    >
                      {chipLabel}
                    </button>
                  );
                })}
              </div>
              <input
                type="text"
                value={authReason}
                onChange={(e) => setAuthReason(e.target.value)}
                placeholder={t.modalReasonPlaceholder}
                aria-label={t.modalStep1Title}
                className="w-full px-3 py-2 rounded bg-slate-950 border border-slate-700 text-xs text-white focus:border-emerald-400 focus:outline-none"
              />
              <div className="flex justify-end text-[11px]">
                <span className={isReasonValid ? "text-emerald-400 font-semibold" : "text-amber-300"}>
                  {isReasonValid
                    ? `✓ ${t.modalStep1Valid}`
                    : `${Math.max(0, 8 - authReason.trim().length)} ${t.modalStep1Remaining}`}
                </span>
              </div>
            </div>

            {/* Step 2: 6-Digit Numeric OTP PIN Confirmation */}
            <div className="space-y-2.5 pt-2 border-t border-slate-800">
              <div className="text-xs font-bold text-slate-200">{t.modalStep2Title}</div>
              <p className="text-xs text-slate-400 leading-relaxed">{t.modalStep2Instruction}</p>
              <div className="flex items-center justify-between gap-2 rounded-lg bg-slate-950 border border-amber-500/40 px-4 py-2.5">
                <code
                  data-testid="expected-auth-pin"
                  className="text-xl font-mono font-extrabold tracking-[0.25em] text-amber-300 select-none"
                >
                  {expectedPin.length === 6
                    ? `${expectedPin.slice(0, 3)} ${expectedPin.slice(3)}`
                    : "··· ···"}
                </code>
                <button
                  type="button"
                  onClick={() => void requestNewPinForDevice(authDevice.device_id)}
                  className="px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs font-semibold text-slate-200 flex items-center gap-1.5 shrink-0"
                >
                  <RefreshCw className="w-3.5 h-3.5" />
                  <span>{t.modalPinRefreshBtn}</span>
                </button>
              </div>

              <div className="flex items-center justify-center gap-2 pt-1">
                {pinDigits.map((digit, idx) => (
                  <input
                    key={idx}
                    ref={(el) => {
                      pinInputRefs.current[idx] = el;
                    }}
                    type="text"
                    inputMode="numeric"
                    autoComplete="one-time-code"
                    maxLength={6}
                    value={digit}
                    onChange={(e) => handlePinDigitChange(idx, e.target.value)}
                    onKeyDown={(e) => handlePinKeyDown(idx, e)}
                    onPaste={handlePinPaste}
                    aria-label={`${t.modalPinDigitAria} ${idx + 1}`}
                    className={`w-11 h-12 text-center text-lg font-mono font-bold rounded-lg bg-slate-950 border-2 text-white focus:outline-none transition-colors ${
                      isTokenMatched
                        ? "border-emerald-400 text-emerald-300"
                        : isPinComplete
                          ? "border-red-500 text-red-300"
                          : digit
                            ? "border-amber-400"
                            : "border-slate-700 focus:border-amber-400"
                    }`}
                  />
                ))}
              </div>

              <div
                className={`text-[11px] font-semibold text-center ${
                  isTokenMatched
                    ? "text-emerald-400"
                    : isPinComplete
                      ? "text-red-400"
                      : "text-slate-400"
                }`}
              >
                {isTokenMatched
                  ? `✓ ${t.modalTokenMatched}`
                  : isPinComplete
                    ? `✕ ${t.modalTokenMismatch}`
                    : t.modalPinPending}
              </div>

              {authDevice.identity_persistable && (
                <label className="flex items-start gap-2 pt-2 text-xs text-slate-300 cursor-pointer select-none">
                  <input
                    type="checkbox"
                    checked={authRememberPolicy}
                    onChange={(e) => setAuthRememberPolicy(e.target.checked)}
                    className="mt-0.5 w-3.5 h-3.5 accent-amber-500"
                  />
                  <span>{t.modalRememberPolicyLabel}</span>
                </label>
              )}
            </div>

            {authError && <p className="text-xs text-red-400 font-semibold">{authError}</p>}

            <div className="flex justify-end gap-2 pt-1">
              <button
                type="button"
                onClick={() => setAuthDevice(null)}
                className="px-3 py-2 rounded bg-slate-800 hover:bg-slate-700 text-xs font-semibold"
              >
                {t.modalCancel}
              </button>
              <button
                type="button"
                disabled={!canConfirmAuth}
                onClick={handleConfirmAuthorize}
                className={`px-4 py-2 rounded text-xs font-bold transition-colors ${
                  canConfirmAuth
                    ? "bg-red-600 hover:bg-red-500 text-white cursor-pointer"
                    : "bg-slate-800 text-slate-500 border border-slate-700 cursor-not-allowed"
                }`}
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

      {/* DriverHealth & Platform Telemetry Footer */}
      <footer className="border-t border-slate-800 bg-slate-900/80 px-6 py-2.5 text-[11px] font-mono text-slate-400">
        <div className="max-w-7xl mx-auto flex flex-wrap items-center justify-between gap-2">
          <div>
            {t.driverFooterLabel}:{" "}
            <span className="text-slate-200">
              {status?.driver_health?.driver_name ?? "aegis_hal"} ·{" "}
              {status?.driver_health?.driver_mode ?? "USER_MODE"}
            </span>
            {status?.driver_health?.abi_version
              ? ` · ABI ${status.driver_health.abi_version}`
              : ""}
          </div>
          <div>
            {status?.driver_health?.os_version ?? status?.platform ?? "aegis"} · v
            {status?.version ?? "1.1.2"}
          </div>
        </div>
      </footer>
    </div>
  );
}
