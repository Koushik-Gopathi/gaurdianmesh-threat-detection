/*
 * AttackReplayPage — step-by-step reconstruction of how the engine reached a verdict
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
import { getAnalysis, serverLabel, useAnalysisHistory, type AnalysisRecord } from "@/lib/analysisHistory";

type StepStatus = "completed" | "alert" | "blocked";
interface ReplayStep {
  id: string;
  label: string;
  sub: string;
  icon: React.ElementType;
  color: string;
  description: string;
  status: StepStatus;
}

const TEAL = "#00D4AA";
const AMBER = "#F59E0B";
const RED = "#EF4444";

function buildSteps(r: AnalysisRecord): ReplayStep[] {
  const steps: ReplayStep[] = [
    {
      id: "input",
      label: "Interaction Received",
      sub: `${serverLabel(r.server)} · ${r.input.length} characters`,
      icon: Inbox,
      color: TEAL,
      description: r.input.length > 220 ? r.input.slice(0, 220) + "…" : r.input,
      status: "completed",
    },
    {
      id: "normalize",
      label: "Normalisation & Decoding",
      sub: r.signals.some((s) => s.layer === "decoded") ? "Encoded payload unwrapped and re-scanned" : "Unicode folded, invisible characters stripped",
      icon: Binary,
      color: r.signals.some((s) => s.layer === "decoded") ? AMBER : TEAL,
      description: "Text is NFKC-normalised, zero-width and tag characters are removed, leetspeak and spaced-out words are rejoined, and base64 / URL / hex / entity layers are decoded so every detector also sees the hidden content.",
      status: r.signals.some((s) => s.layer === "decoded") ? "alert" : "completed",
    },
  ];

  if (r.signals.length === 0) {
    steps.push({
      id: "detect-none",
      label: "Threat Detection",
      sub: "No detector produced an indicator",
      icon: ScanSearch,
      color: TEAL,
      description: "Prompt-injection, exfiltration, command, SQL, XSS, traversal, secret, phishing, URL and supply-chain detectors all ran without a match.",
      status: "completed",
    });
  } else {
    r.signals.slice(0, 4).forEach((s, i) => {
      const strong = s.severity >= 0.5;
      steps.push({
        id: `signal-${i}`,
        label: s.name,
        sub: `${s.category} · severity ${Math.round(s.severity * 100)}%${s.layer === "decoded" ? " · in decoded payload" : ""}`,
        icon: ScanSearch,
        color: strong ? RED : AMBER,
        description: `Matched evidence: ${s.evidence}`,
        status: "alert",
      });
    });
    if (r.signals.length > 4) {
      steps.push({
        id: "signal-more",
        label: `+${r.signals.length - 4} more indicators`,
        sub: r.signals.slice(4).map((s) => s.name).join(", "),
        icon: ShieldAlert,
        color: AMBER,
        description: "Lower-severity indicators that also contributed to the score.",
        status: "alert",
      });
    }
  }

  steps.push({
    id: "risk",
    label: "Risk Engine",
    sub: `Risk ${r.riskScore}/100 · ${r.status} · confidence ${r.confidence}%`,
    icon: BarChart3,
    color: r.status === "SAFE" ? TEAL : r.status === "HIGH RISK" ? RED : AMBER,
    description: `Indicator severities${r.server ? `, adjusted for the ${r.server} context,` : ""} are combined with a noisy-OR: risk = 1 − Π(1 − severity). Independent evidence adds up but never exceeds 100.`,
    status: r.status === "SAFE" ? "completed" : "alert",
  });

  steps.push({
    id: "decision",
    label: r.decision === "blocked" ? "BLOCKED" : r.decision === "warning" ? "HELD FOR REVIEW" : "ALLOWED",
    sub: r.recommendation.split(". ")[0],
    icon: r.decision === "blocked" ? ShieldX : r.decision === "warning" ? AlertTriangle : ShieldCheck,
    color: r.decision === "blocked" ? RED : r.decision === "warning" ? AMBER : TEAL,
    description: r.recommendation,
    status: r.decision === "blocked" ? "blocked" : r.decision === "warning" ? "alert" : "completed",
  });
  return steps;
}

function MeshNodeLayout({ count }: { count: number }) {
  const ys = Array.from({ length: count }, (_, i) => 20 + (i * 360) / Math.max(1, count - 1));
  return (
    <svg viewBox="0 0 200 400" className="w-full h-full max-w-[260px] opacity-60">
      {ys.slice(0, -1).map((y, i) => (
        <line key={`line-${i}`} x1="100" y1={y} x2="100" y2={ys[i + 1]} stroke={TEAL} strokeWidth="1" strokeDasharray="4 4" opacity="0.3" />
      ))}
      {ys.map((y, i) => (
        <g key={i}>
          <circle cx="100" cy={y} r="12" fill="none" stroke={TEAL} strokeWidth="1" opacity="0.3">
            <animate attributeName="r" values="12;20;12" dur="3s" begin={`${i * 0.4}s`} repeatCount="indefinite" />
            <animate attributeName="opacity" values="0.3;0;0.3" dur="3s" begin={`${i * 0.4}s`} repeatCount="indefinite" />
          </circle>
          <circle cx="100" cy={y} r="12" fill="none" stroke={TEAL} strokeWidth="1.5" opacity="0.6" />
          <circle cx="100" cy={y} r="4" fill={TEAL} opacity="0.8" />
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
  const record = (requestedId ? getAnalysis(requestedId) : undefined) ?? history.find((r) => r.status !== "SAFE") ?? history[0];
  const steps = useMemo(() => (record ? buildSteps(record) : []), [record]);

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
      <div className="max-w-3xl mx-auto">
        <Card className="bg-card/60 border-border/50">
          <CardContent className="p-10 text-center">
            <Radio size={40} className="mx-auto mb-4 text-teal" />
            <h3 className="font-display text-xl font-bold text-foreground mb-2">Nothing to replay yet</h3>
            <p className="text-muted-foreground mb-6">Replays are reconstructed from analyses you run, so there is no pre-recorded attack here.</p>
            <Link href="/analyze">
              <Button className="bg-teal text-background hover:bg-teal/90">
                <ScanSearch size={16} className="mr-2" /> Analyze an interaction
              </Button>
            </Link>
          </CardContent>
        </Card>
      </div>
    );
  }

  const showFlow = currentStep >= 0;
  const top = record.signals[0];
  const flagged = history.filter((r) => r.status !== "SAFE");
  const options = flagged.some((r) => r.id === record.id) ? flagged : [record, ...flagged];

  return (
    <div className="max-w-5xl mx-auto">
      <div className="flex flex-wrap items-center justify-between gap-3 mb-6">
        <div>
          <h1 className="font-display text-2xl font-bold text-foreground">Attack Replay</h1>
          <p className="text-sm text-muted-foreground mt-1">Step-by-step reconstruction of how {record.id} was evaluated</p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Select value={record.id} onValueChange={(id) => setLocation(`/replay?id=${id}`)}>
            <SelectTrigger className="w-64 bg-background/50 border-border/50">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {options.slice(0, 50).map((r) => (
                <SelectItem key={r.id} value={r.id}>
                  <span className="font-mono text-xs">{r.id}</span> · {r.riskScore} · {r.category}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
          <Button onClick={playReplay} disabled={isPlaying} className="bg-teal text-background hover:bg-teal/90">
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
      </div>

      <Card className="bg-card/60 border-border/50">
        <CardContent className="p-6 md:p-10">
          <AnimatePresence mode="wait">
            {!showFlow ? (
              <motion.div key="empty" initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }} transition={{ duration: 0.3 }} className="flex flex-col lg:flex-row items-center gap-8">
                <div className="w-full lg:w-1/2 h-[360px] relative flex items-center justify-center">
                  <MeshNodeLayout count={steps.length} />
                  <div className="absolute top-4 left-4 flex flex-col gap-2">
                    <Badge variant="outline" className="text-[10px] border-teal/30 text-teal bg-teal/5">
                      <Radio size={10} className="mr-1 animate-pulse" /> {steps.length} stages
                    </Badge>
                    <Badge variant="outline" className="text-[10px] border-crimson/30 text-crimson bg-crimson/5">
                      <AlertTriangle size={10} className="mr-1" /> {record.signals.length} indicators
                    </Badge>
                  </div>
                </div>

                <div className="w-full lg:w-1/2 space-y-4">
                  <div className="flex items-center gap-3 mb-2">
                    <div className="w-10 h-10 rounded-xl bg-crimson/10 flex items-center justify-center">
                      <ShieldAlert size={20} className="text-crimson" />
                    </div>
                    <div>
                      <p className="text-sm font-semibold text-foreground">{record.status}</p>
                      <p className="text-xs text-muted-foreground">
                        {new Date(record.timestamp).toLocaleString()} — {serverLabel(record.server)}
                      </p>
                    </div>
                  </div>
                  <div className="space-y-3">
                    {[
                      { label: "Category", value: record.category },
                      { label: "Strongest indicator", value: top?.name ?? "—" },
                      { label: "Risk score", value: `${record.riskScore}/100` },
                      { label: "Confidence", value: `${record.confidence}%` },
                      { label: "Decision", value: record.decision.toUpperCase() },
                    ].map((item) => (
                      <div key={item.label} className="flex items-center justify-between gap-3 py-1.5 border-b border-border/30">
                        <span className="text-xs text-muted-foreground">{item.label}</span>
                        <span className="text-xs font-mono font-medium text-foreground text-right">{item.value}</span>
                      </div>
                    ))}
                  </div>
                  <p className="text-xs text-foreground/80 leading-relaxed pt-3 border-t border-border/50">{record.explanation}</p>
                  <div className="flex gap-2">
                    <Button onClick={playReplay} size="sm" className="bg-teal text-background hover:bg-teal/90">
                      <Play size={14} className="mr-2" /> Replay
                    </Button>
                    <Link href={`/threat-report?id=${record.id}`}>
                      <Button size="sm" variant="outline" className="border-border/50">
                        <FileText size={14} className="mr-2" /> Full report
                      </Button>
                    </Link>
                  </div>
                </div>
              </motion.div>
            ) : (
              <motion.div key="replay" initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }} className="flex flex-col items-center">
                {steps.map((step, i) => {
                  const isVisible = currentStep >= i;
                  const isActive = currentStep === i;
                  const Icon = step.icon;
                  const danger = step.status !== "completed";
                  return (
                    <div key={step.id} className="flex flex-col items-center w-full">
                      <AnimatePresence>
                        {isVisible && (
                          <motion.div
                            initial={{ opacity: 0, scale: 0.85, y: 16 }}
                            animate={{ opacity: 1, scale: 1, y: 0 }}
                            transition={{ duration: 0.4, ease: [0.23, 1, 0.32, 1] }}
                            className={`w-full max-w-lg p-4 rounded-xl border transition-all duration-500 ${danger ? "bg-crimson/5 border-crimson/20" : "bg-teal/5 border-teal/20"} ${isActive ? "ring-1 ring-teal/30" : ""}`}
                            style={isActive ? { boxShadow: `0 0 40px ${step.color}20` } : {}}
                          >
                            <div className="flex items-center gap-4">
                              <div className="w-12 h-12 rounded-xl flex items-center justify-center shrink-0" style={{ backgroundColor: `${step.color}15` }}>
                                <Icon size={22} style={{ color: step.color }} />
                              </div>
                              <div className="flex-1 min-w-0">
                                <div className="flex items-center gap-2 mb-0.5">
                                  <h3 className="font-display font-semibold text-sm text-foreground">{step.label}</h3>
                                  {step.status === "alert" && <AlertTriangle size={14} className="text-crimson" />}
                                  {step.status === "blocked" && <ShieldX size={14} className="text-crimson" />}
                                  {step.status === "completed" && <CheckCircle2 size={14} className="text-teal" />}
                                </div>
                                <p className="text-xs text-muted-foreground font-mono truncate">{step.sub}</p>
                              </div>
                            </div>
                            <AnimatePresence>
                              {isActive && (
                                <motion.p
                                  initial={{ opacity: 0, height: 0 }}
                                  animate={{ opacity: 1, height: "auto" }}
                                  exit={{ opacity: 0, height: 0 }}
                                  transition={{ duration: 0.3, delay: 0.15 }}
                                  className="text-xs text-muted-foreground mt-3 pt-2 border-t border-border/30 break-words"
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
                          <div className={`w-px h-6 ${currentStep >= i ? (danger ? "bg-crimson/40" : "bg-teal/40") : "bg-muted/50"}`} />
                        </div>
                      )}
                    </div>
                  );
                })}
              </motion.div>
            )}
          </AnimatePresence>

          {showFlow && (
            <div className="mt-8 pt-6 border-t border-border/50 flex items-center justify-between">
              <span className="text-xs text-muted-foreground font-mono">
                Step {currentStep + 1} of {steps.length}
              </span>
              <div className="flex gap-1">
                {steps.map((_, i) => (
                  <div key={i} className={`h-1.5 rounded-full transition-all duration-300 ${currentStep >= i ? "w-6 bg-teal" : "w-3 bg-muted"}`} />
                ))}
              </div>
            </div>
          )}
        </CardContent>
      </Card>

      <div className="mt-6 grid md:grid-cols-2 gap-4">
        <Card className="bg-card/60 border-border/50">
          <CardContent className="p-5">
            <div className="flex items-center gap-2 mb-3">
              <ShieldAlert size={16} className="text-crimson" />
              <h4 className="text-sm font-semibold text-foreground">Indicators</h4>
            </div>
            {record.signals.length === 0 ? (
              <p className="text-xs text-muted-foreground">None.</p>
            ) : (
              <div className="space-y-2">
                {record.signals.map((s) => (
                  <div key={s.id} className="flex justify-between gap-3 text-xs">
                    <span className="text-foreground">{s.name}</span>
                    <span className="font-mono text-muted-foreground">{Math.round(s.severity * 100)}%</span>
                  </div>
                ))}
              </div>
            )}
          </CardContent>
        </Card>
        <Card className="bg-card/60 border-border/50">
          <CardContent className="p-5">
            <div className="flex items-center gap-2 mb-3">
              <Shield size={16} className="text-teal" />
              <h4 className="text-sm font-semibold text-foreground">Recommended Response</h4>
            </div>
            <p className="text-xs text-foreground leading-relaxed">{record.recommendation}</p>
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
