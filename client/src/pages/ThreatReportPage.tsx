/*
 * ThreatReportPage — a saved scan, presented the way the Analyze page presents a live one:
 * the analysed text with its triggers highlighted on the left, the verdict and indicators on the right.
 */
import { useMemo, useState } from "react";
import { useLocation, useSearch } from "wouter";
import { motion } from "framer-motion";
import { ArrowRight, FileSearch, History as HistoryIcon, ScanSearch } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { getAnalysis, serverLabel, useAnalysisHistory } from "@/lib/analysisHistory";
import { findSpans, segment } from "@/lib/highlight";
import { ScanVerdictCard } from "@/components/verdict/ScanVerdictCard";

export default function ThreatReportPage() {
  const [, setLocation] = useLocation();
  const search = useSearch();
  const history = useAnalysisHistory();
  const requestedId = new URLSearchParams(search).get("id");
  const report = requestedId ? getAnalysis(requestedId) : history[0];
  const [hovered, setHovered] = useState<string | null>(null);

  const segments = useMemo(
    () => (report && report.signals.length ? segment(report.input, findSpans(report.input, report.signals)) : []),
    [report],
  );

  if (!report) {
    return (
      <div className="mx-auto max-w-6xl">
        <header className="mb-6">
          <h1 className="font-display text-2xl font-bold text-foreground">Threat report</h1>
          <p className="mt-1 text-sm text-muted-foreground">
            The full evidence behind one scan: what was analysed, what triggered the score, and what to do about it.
          </p>
        </header>
        <Card className="border-border/50 bg-card/60">
          <CardContent className="px-5 py-12 text-center">
            <FileSearch size={32} className="mx-auto mb-3 text-muted-foreground/40" />
            <p className="text-sm font-medium text-foreground">
              {requestedId ? "That report is not in this browser's history" : "No reports yet"}
            </p>
            <p className="mx-auto mt-1 max-w-sm text-xs text-muted-foreground">
              {requestedId
                ? `No saved scan matches ${requestedId}. History is kept in this browser only.`
                : "Reports are created when you save a scan on the Analyze page. Nothing leaves your browser."}
            </p>
            <Button onClick={() => setLocation("/analyze")} className="mt-5 bg-teal text-background hover:bg-teal/90">
              <ScanSearch size={15} className="mr-1.5" /> Analyze an interaction
            </Button>
          </CardContent>
        </Card>
      </div>
    );
  }

  return (
    <div className="mx-auto max-w-6xl">
      <motion.header initial={{ opacity: 0, y: 8 }} animate={{ opacity: 1, y: 0 }} transition={{ duration: 0.25 }} className="mb-6">
        <h1 className="font-display text-2xl font-bold text-foreground">Threat report</h1>
        <p className="mt-1 break-words font-mono text-xs text-muted-foreground">
          {report.id} · {serverLabel(report.server)} · {new Date(report.timestamp).toLocaleString()}
        </p>
      </motion.header>

      <div className="grid gap-6 lg:grid-cols-[1fr_380px]">
        <div className="min-w-0 space-y-4">
          <Card className="border-border/50 bg-card/60">
            <CardContent className="p-5">
              <p className="mb-2 text-xs font-medium uppercase tracking-wider text-muted-foreground">Assessment</p>
              <p className="text-sm leading-relaxed text-foreground">{report.explanation}</p>
            </CardContent>
          </Card>

          <Card className="border-border/50 bg-card/60">
            <CardContent className="p-5">
              <p className="mb-3 text-xs font-medium uppercase tracking-wider text-muted-foreground">
                {segments.length > 0 ? "What triggered the score" : "Analysed content"}
              </p>
              <pre className="max-h-96 overflow-auto whitespace-pre-wrap break-words rounded-lg border border-border/30 bg-background/40 p-4 font-mono text-xs leading-relaxed text-muted-foreground">
                {segments.length > 0
                  ? segments.map((seg, i) =>
                      seg.signalIds.length ? (
                        <mark
                          key={i}
                          className={`rounded px-0.5 transition-colors ${
                            hovered && seg.signalIds.includes(hovered)
                              ? "bg-crimson/40 text-foreground"
                              : "bg-amber/20 text-foreground"
                          }`}
                        >
                          {seg.text}
                        </mark>
                      ) : (
                        <span key={i}>{seg.text}</span>
                      ),
                    )
                  : report.input}
              </pre>
            </CardContent>
          </Card>
        </div>

        <div className="space-y-3 lg:sticky lg:top-6 lg:self-start">
          <ScanVerdictCard record={report} onHover={setHovered} showEvidence>
            <div className="mt-4 flex flex-wrap gap-2">
              {report.signals.length > 0 && (
                <Button
                  onClick={() => setLocation(`/replay?id=${report.id}`)}
                  className="flex-1 bg-teal text-background hover:bg-teal/90"
                >
                  <HistoryIcon size={15} className="mr-1.5" /> Replay detection
                </Button>
              )}
              <Button variant="outline" onClick={() => setLocation("/analyze")} className="flex-1 border-border/50">
                Analyze another
              </Button>
            </div>
          </ScanVerdictCard>
          <button
            type="button"
            onClick={() => setLocation("/dashboard")}
            className="inline-flex w-full items-center justify-center gap-1.5 rounded-md py-1 text-xs text-muted-foreground transition-colors hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal/50"
          >
            Back to dashboard <ArrowRight size={13} />
          </button>
        </div>
      </div>
    </div>
  );
}
