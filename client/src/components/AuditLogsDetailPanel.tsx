/*
 * AuditLogsDetailPanel — Slide-out panel showing the full stored analysis record
 * Opens when clicking an audit log row
 */
import { motion, AnimatePresence } from "framer-motion";
import { X, Copy, Download, FileText } from "lucide-react";
import { Link } from "wouter";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { toast } from "sonner";
import { serverLabel, type AnalysisRecord } from "@/lib/analysisHistory";
import { auditJson } from "@/lib/historyExport";
import { screeningFailure } from "@/lib/screeningFailure";
import { UnscreenedVerdict } from "@/components/verdict/Unscreened";

interface AuditLogsDetailPanelProps {
  entry: AnalysisRecord | null;
  onClose: () => void;
}

export function downloadFile(name: string, content: string, type: string) {
  const url = URL.createObjectURL(new Blob([content], { type }));
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

export default function AuditLogsDetailPanel({ entry, onClose }: AuditLogsDetailPanelProps) {
  // A one-record export is the same file format as the list export, minus the array.
  const json = entry ? JSON.stringify(JSON.parse(auditJson([entry]))[0], null, 2) : "";
  const failure = entry ? screeningFailure(entry) : null;

  return (
    <AnimatePresence>
      {entry && (
        <>
          <motion.div initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }} onClick={onClose} className="fixed inset-0 bg-black/50 z-40" />
          <motion.div
            initial={{ x: "100%" }}
            animate={{ x: 0 }}
            exit={{ x: "100%" }}
            transition={{ type: "spring", damping: 30, stiffness: 300 }}
            className="fixed right-0 top-0 h-screen w-full max-w-2xl bg-background border-l border-border/50 z-50 overflow-y-auto"
          >
            <div className="sticky top-0 bg-background/95 backdrop-blur border-b border-border/50 p-6 flex items-center justify-between">
              <div>
                <h2 className="font-display text-xl font-bold text-foreground">Audit Log Details</h2>
                <p className="text-xs text-muted-foreground mt-1 font-mono">{entry.id}</p>
              </div>
              <button onClick={onClose} className="text-muted-foreground hover:text-foreground transition-colors" aria-label="Close">
                <X size={20} />
              </button>
            </div>

            <div className="p-6 space-y-6">
              {failure && <UnscreenedVerdict failure={failure} />}

              <div className="grid grid-cols-2 gap-3">
                {[
                  ...(failure ? [] : [["Decision", entry.decision.toUpperCase()], ["Status", `${entry.status} (${entry.riskScore})`]]),
                  ["Server", serverLabel(entry.server)],
                  ...(entry.direction ? [["Direction", entry.direction], ["Upstream", entry.upstream ?? "-"], ["Enforced", entry.enforced ?? "-"]] : []),
                  ...(failure ? [] : [["Confidence", `${entry.confidence}%`], ["Category", entry.category]]),
                  ["Timestamp", new Date(entry.timestamp).toLocaleString()],
                ].map(([label, value]) => (
                  <div key={label} className="p-3 rounded-lg bg-background/50 border border-border/30">
                    <p className="text-xs text-muted-foreground mb-1">{label}</p>
                    <p className="text-xs font-mono text-foreground">{value}</p>
                  </div>
                ))}
              </div>

              {entry.signals.length > 0 && (
                <div className="space-y-2">
                  <h3 className="text-sm font-semibold text-foreground uppercase tracking-wider">Indicators</h3>
                  {entry.signals.map((s) => (
                    <div key={s.id} className="p-3 rounded-lg bg-background/50 border border-border/30">
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-sm font-medium text-foreground">{s.name}</span>
                        <Badge variant="outline" className="text-[10px] font-mono">{Math.round(s.severity * 100)}%</Badge>
                      </div>
                      <p className="text-[11px] font-mono text-muted-foreground mt-1 break-all">{s.evidence}</p>
                    </div>
                  ))}
                </div>
              )}

              <div className="space-y-3">
                <div className="flex items-center justify-between">
                  <h3 className="text-sm font-semibold text-foreground uppercase tracking-wider">Record JSON</h3>
                  <div className="flex gap-2">
                    <Link href={`/threat-report?id=${entry.id}`}>
                      <Button size="sm" variant="outline" className="border-border/50 text-xs">
                        <FileText size={12} className="mr-1" /> Report
                      </Button>
                    </Link>
                    <Button
                      size="sm"
                      variant="outline"
                      className="border-border/50 text-xs"
                      onClick={() => navigator.clipboard.writeText(json).then(() => toast.success("JSON copied to clipboard"))}
                    >
                      <Copy size={12} className="mr-1" /> Copy
                    </Button>
                    <Button size="sm" variant="outline" className="border-border/50 text-xs" onClick={() => downloadFile(`${entry.id}.json`, json, "application/json")}>
                      <Download size={12} className="mr-1" /> Download
                    </Button>
                  </div>
                </div>
                <pre className="p-4 rounded-lg bg-background/50 border border-border/30 overflow-x-auto text-[11px] font-mono text-muted-foreground whitespace-pre-wrap break-words">
                  {json}
                </pre>
              </div>
            </div>
          </motion.div>
        </>
      )}
    </AnimatePresence>
  );
}
