/*
 * AttackReplayPage â€” step-by-step reconstruction of how the engine reached a verdict
 * The replay is built from a stored analysis record: its input, decoded layers, the
 * indicators that fired (with evidence), the risk calculation and the final decision.
 */
import { useState, useEffect, useCallback, useMemo, useRef } from "react";
import { motion, AnimatePresence } from "framer-motion";
import { Link, useLocation, useSearch } from "wouter";
import {
  ShieldAlert,
  Shield,
  ScanSearch,
  Zap,
  CheckCircle2,
  Play,
  RotateCcw,
  Inbox,
  ShieldCheck,
  AlertTriangle,
  BarChart3,
  FileText,
  ShieldX,
  Binary,
  Radio,
} from "lucide-react";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { getAnalysis, serverLabel, useAnalysisHistory } from "@/lib/analysisHistory";
import { buildReplaySteps, type StepIcon } from "@/lib/replaySteps";
import { screeningFailure } from "@/lib/screeningFailure";
import { EmptyState } from "@/components/EmptyState";
import { ScanVerdictCard } from "@/components/verdict/ScanVerdictCard";

const STEP_ICONS: Record<StepIcon, React.ElementType> = {
  input: Inbox,
  decode: Binary,
  detect: ScanSearch,
  more: ShieldAlert,
  risk: BarChart3,
  blocked: ShieldX,
  warning: AlertTriangle,
  allowed: ShieldCheck,
};

function MeshNodeLayout({ count }: { count: number }) {
  const ys = Array.from({ length: count }, (_, i) => 20 + (i * 360) / Math.max(1, count - 1));
  return (
    <svg viewBox="0 0 200 400" className="h-full w-full max-w-[260px] text-teal opacity-60" aria-hidden="true">
      {ys.slice(0, -1).map((y, i) => (
        <line key={`line-${i}`} x1="100" y1={y} x2="100" y2={ys[i + 1]} stroke="currentColor" strokeWidth="1" strokeDasharray="4 4" opacity="0.3" />
      ))}
      {ys.map((y, i) => (
        <g key={i}>
          <circle cx="100" cy={y} r="12" fill="none" stroke="currentColor" strokeWidth="1" opacity="0.3">
            <animate attributeName="r" values="12;20;12" dur="3s" begin={`${i * 0.4}s`} repeatCount="indefinite" />
            <animate attributeName="opacity" values="0.3;0;0.3" dur="3s" begin={`${i * 0.4}s`} repeatCount="indefinite" />
          </circle>
          <circle cx="100" cy={y} r="12" fill="none" stroke="currentColor" strokeWidth="1.5" opacity="0.6" />
          <circle cx="100" cy={y} r="4" fill="currentColor" opacity="0.8" />
        </g>
      ))}
    </svg>
  );
}

export default function AttackReplayPage() {
  const history = useAnalysisHistory();
  const search = useSearch();
  const [, setLocation] = useLocation();
  const requestedId = new URLSearchParams(search).get("id");
  // With nothing requested, open on a real detection rather than a failed screening.
  const record =
    (requestedId ? getAnalysis(requestedId) : undefined) ?? history.find((r) => !r.screeningError && r.status !== "SAFE") ?? history[0];
  const steps = useMemo(() => (record ? buildReplaySteps(record, serverLabel(record.server)) : []), [record]);

  const [currentStep, setCurrentStep] = useState(-1);
  const [isPlaying, setIsPlaying] = useState(false);
  const timers = useRef<ReturnType<typeof setTimeout>[]>([]);

  const stop = useCallback(() => {
    timers.current.forEach(clearTimeout);
    timers.current = [];
  }, []);

  const playReplay = useCallback(() => {
    stop();
    setIsPlaying(true);
    setCurrentStep(-1);
    steps.forEach((_, i) => {
      timers.current.push(
        setTimeout(() => {
          setCurrentStep(i);
          if (i === steps.length - 1) setIsPlaying(false);
        }, 400 + i * 1400),
      );
    });
  }, [steps, stop]);

  const resetReplay = useCallback(() => {
    stop();
    setCurrentStep(-1);
    setIsPlaying(false);
  }, [stop]);

  useEffect(() => resetReplay, [record?.id, resetReplay]);

  if (!record) {
    return (
      <div className="mx-auto max-w-6xl">
        <header className="mb-6">
          <h1 className="font-display text-2xl font-bold text-foreground">Attack replay</h1>
          <p className="mt-1 text-sm text-muted-foreground">
            Step through how a saved scan was evaluated, from the raw text to the final decision.
          </p>
        </header>
        <Card className="border-border/50 bg-card/60">
          <CardContent className="p-0">
            <EmptyState
              icon={Radio}
              title="Nothing to replay yet"
              message="Replays are rebuilt from scans you save on the Analyze page, so there is no pre-recorded attack here."
            />
          </CardContent>
        </Card>
      </div>
    );
  }

  const failure = screeningFailure(record);
  const showFlow = currentStep >= 0;
  const flagged = history.filter((r) => r.screeningError || r.status !== "SAFE");
  const options = flagged.some((r) => r.id === record.id) ? flagged : [record, ...flagged];

  return (
    <div className="mx-auto max-w-6xl">
      <header className="mb-6 flex flex-wrap items-center justify-between gap-3">
        <div className="min-w-0">
          <h1 className="font-display text-2xl font-bold text-foreground">Attack replay</h1>
          <p className="mt-1 break-words text-sm text-muted-foreground">
            {failure ? (
              <>
                Nothing to replay for <span className="font-mono text-xs">{record.id}</span>: screening did not run
              </>
            ) : (
              <>
                Step-by-step reconstruction of how <span className="font-mono text-xs">{record.id}</span> was evaluated
              </>
            )}
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Select value={record.id} onValueChange={(id) => setLocation(`/replay?id=${id}`)}>
            <SelectTrigger aria-label="Choose a scan to replay" className="w-full border-border/50 bg-background/50 sm:w-64">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {options.slice(0, 50).map((r) => (
                <SelectItem key={r.id} value={r.id}>
                  <span className="font-mono text-xs">{r.id}</span> · {screeningFailure(r)?.label ?? `${r.riskScore} · ${r.category}`}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
          <Button onClick={playReplay} disabled={isPlaying || !!failure} className="bg-teal text-background hover:bg-teal/90">
            {isPlaying ? (
              <>
                <Zap size={16} className="mr-2 animate-pulse" /> Replaying...
              </>
            ) : (
              <>
                <Play size={16} className="mr-2" /> Replay
              </>
            )}
          </Button>
          <Button variant="outline" onClick={resetReplay} className="border-border/50">
            <RotateCcw size={16} className="mr-1" /> Reset
          </Button>
        </div>
      </header>

      <div className="grid gap-6 lg:grid-cols-[1fr_380px]">
        <Card className="min-w-0 border-border/50 bg-card/60">
          <CardContent className="p-5 md:p-8">
            <AnimatePresence mode="wait">
              {failure ? (
                <motion.div key={`failed-${record.id}`} initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }} className="flex flex-col items-center gap-4 py-10 text-center">
                  <p className="font-display text-lg font-bold text-foreground">{failure.headline}</p>
                  <p className="max-w-md text-xs leading-relaxed text-foreground/80">
                    {failure.detail} No detector ran and no score was calculated, so there are no steps to replay.
                  </p>
                  <p className="text-xs text-muted-foreground">
                    {new Date(record.timestamp).toLocaleString()} · {serverLabel(record.server)}
                  </p>
                </motion.div>
              ) : !showFlow ? (
                <motion.div key="idle" initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }} transition={{ duration: 0.3 }} className="flex flex-col items-center gap-5 text-center">
                  <div className="relative flex h-[260px] w-full items-center justify-center">
                    <MeshNodeLayout count={steps.length} />
                    <Badge variant="outline" className="absolute left-2 top-2 border-teal/30 bg-teal/5 text-[10px] text-teal">
                      <Radio size={10} className="mr-1" /> {steps.length} stages
                    </Badge>
                  </div>
                  <p className="max-w-md text-xs leading-relaxed text-foreground/80">{record.explanation}</p>
                  <p className="text-xs text-muted-foreground">
                    {new Date(record.timestamp).toLocaleString()} · {serverLabel(record.server)}
                  </p>
                  <Button onClick={playReplay} size="sm" className="bg-teal text-background hover:bg-teal/90">
                    <Play size={14} className="mr-2" /> Replay
                  </Button>
                </motion.div>
              ) : (
                <motion.div key="replay" initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }} className="flex flex-col items-center" aria-live="polite">
                  {steps.map((step, i) => {
                    const isVisible = currentStep >= i;
                    const isActive = currentStep === i;
                    const Icon = STEP_ICONS[step.icon];
                    const StatusIcon = step.status === "blocked" ? ShieldX : step.status === "alert" ? AlertTriangle : CheckCircle2;
                    return (
                      <div key={step.id} className="flex w-full flex-col items-center">
                        <AnimatePresence>
                          {isVisible && (
                            <motion.div
                              initial={{ opacity: 0, scale: 0.85, y: 16 }}
                              animate={{ opacity: 1, scale: 1, y: 0 }}
                              transition={{ duration: 0.4, ease: [0.23, 1, 0.32, 1] }}
                              className="w-full max-w-lg rounded-xl border p-4 transition-all duration-500"
                              style={{
                                borderColor: `${step.stroke}${isActive ? "66" : "33"}`,
                                backgroundColor: `${step.stroke}0D`,
                                boxShadow: isActive ? `0 0 40px ${step.stroke}20` : undefined,
                              }}
                            >
                              <div className="flex items-center gap-4">
                                <div className="flex h-12 w-12 shrink-0 items-center justify-center rounded-xl" style={{ backgroundColor: `${step.stroke}22` }}>
                                  <Icon size={22} style={{ color: step.stroke }} />
                                </div>
                                <div className="min-w-0 flex-1">
                                  <div className="mb-0.5 flex items-center gap-2">
                                    <h3 className="font-display text-sm font-semibold text-foreground">{step.label}</h3>
                                    <StatusIcon size={14} style={{ color: step.stroke }} aria-hidden="true" />
                                  </div>
                                  <p className="truncate font-mono text-xs text-muted-foreground">{step.sub}</p>
                                </div>
                              </div>
                              <AnimatePresence>
                                {isActive && (
                                  <motion.p
                                    initial={{ opacity: 0, height: 0 }}
                                    animate={{ opacity: 1, height: "auto" }}
                                    exit={{ opacity: 0, height: 0 }}
                                    transition={{ duration: 0.3, delay: 0.15 }}
                                    className="mt-3 break-words border-t border-border/30 pt-2 text-xs text-muted-foreground"
                                  >
                                    {step.description}
                                  </motion.p>
                                )}
                              </AnimatePresence>
                            </motion.div>
                          )}
                        </AnimatePresence>
                        {i < steps.length - 1 && (
                          <div className="flex items-center justify-center py-1.5">
                            <div className="h-6 w-px" style={{ backgroundColor: currentStep >= i ? `${step.stroke}66` : undefined }} />
                          </div>
                        )}
                      </div>
                    );
                  })}
                </motion.div>
              )}
            </AnimatePresence>

            {showFlow && (
              <div className="mt-8 flex items-center justify-between border-t border-border/50 pt-6">
                <span className="font-mono text-xs text-muted-foreground">
                  Step {currentStep + 1} of {steps.length}
                </span>
                <div className="flex gap-1" aria-hidden="true">
                  {steps.map((_, i) => (
                    <div key={i} className={`h-1.5 rounded-full transition-all duration-300 ${currentStep >= i ? "w-6 bg-teal" : "w-3 bg-muted"}`} />
                  ))}
                </div>
              </div>
            )}
          </CardContent>
        </Card>

        <div className="space-y-3 lg:sticky lg:top-6 lg:self-start">
          <ScanVerdictCard record={record}>
            <div className="mt-4">
              <Link href={`/threat-report?id=${record.id}`}>
                <Button variant="outline" className="w-full border-border/50">
                  <FileText size={15} className="mr-1.5" /> Full report
                </Button>
              </Link>
            </div>
          </ScanVerdictCard>
        </div>
      </div>
    </div>
  );
}
