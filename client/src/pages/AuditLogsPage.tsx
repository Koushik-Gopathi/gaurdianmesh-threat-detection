/*
 * AuditLogsPage — Searchable audit log of every analysis run in this browser
 * Table: Time, Decision, Threat Type, Risk, MCP Server, Content, Top Indicator
 * Filters: Risk Level, Decision Type · Export: CSV, JSON
 */
import { useMemo, useState } from "react";
import { motion } from "framer-motion";
import { Link } from "wouter";
import { Search, Download, ChevronLeft, ChevronRight, CheckCircle2, XCircle, AlertTriangle, ScanSearch } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { toast } from "sonner";
import AuditLogsDetailPanel, { downloadFile } from "@/components/AuditLogsDetailPanel";
import { serverLabel, useAnalysisHistory, type AnalysisRecord } from "@/lib/analysisHistory";

const ITEMS_PER_PAGE = 10;

const csvCell = (v: unknown) => `"${String(v ?? "").replace(/"/g, '""').replace(/\r?\n/g, " ")}"`;

export default function AuditLogsPage() {
  const history = useAnalysisHistory();
  const [searchTerm, setSearchTerm] = useState("");
  const [riskFilter, setRiskFilter] = useState("all");
  const [decisionFilter, setDecisionFilter] = useState("all");
  const [currentPage, setCurrentPage] = useState(1);
  const [selected, setSelected] = useState<AnalysisRecord | null>(null);

  const filteredLogs = useMemo(() => {
    const q = searchTerm.toLowerCase();
    return history.filter((log) => {
      const matchesSearch =
        !q ||
        log.id.toLowerCase().includes(q) ||
        serverLabel(log.server).toLowerCase().includes(q) ||
        log.input.toLowerCase().includes(q) ||
        log.signals.some((s) => s.name.toLowerCase().includes(q));
      return matchesSearch && (riskFilter === "all" || log.status === riskFilter) && (decisionFilter === "all" || log.decision === decisionFilter);
    });
  }, [history, searchTerm, riskFilter, decisionFilter]);

  const totalPages = Math.max(1, Math.ceil(filteredLogs.length / ITEMS_PER_PAGE));
  const page = Math.min(currentPage, totalPages);
  const paginatedLogs = filteredLogs.slice((page - 1) * ITEMS_PER_PAGE, page * ITEMS_PER_PAGE);

  const handleExport = (format: "csv" | "json") => {
    if (!filteredLogs.length) {
      toast.error("Nothing to export");
      return;
    }
    const stamp = new Date().toISOString().slice(0, 19).replace(/[:T]/g, "-");
    if (format === "json") {
      downloadFile(`guardianmesh-audit-${stamp}.json`, JSON.stringify(filteredLogs, null, 2), "application/json");
    } else {
      const header = ["id", "timestamp", "decision", "status", "risk_score", "confidence", "category", "server", "indicators", "content"];
      const rows = filteredLogs.map((r) =>
        [r.id, r.timestamp, r.decision, r.status, r.riskScore, r.confidence, r.category, r.server ?? "", r.signals.map((s) => s.name).join("; "), r.input].map(csvCell).join(","),
      );
      downloadFile(`guardianmesh-audit-${stamp}.csv`, [header.join(","), ...rows].join("\n"), "text/csv");
    }
    toast.success(`Exported ${filteredLogs.length} entries`);
  };

  return (
    <div>
      <div className="flex flex-wrap items-center justify-between gap-3 mb-6">
        <div>
          <h1 className="font-display text-2xl font-bold text-foreground">Audit Logs</h1>
          <p className="text-sm text-muted-foreground mt-1">
            {filteredLogs.length} of {history.length} events
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Button variant="outline" size="sm" className="border-border/50 text-sm" onClick={() => handleExport("csv")}>
            <Download size={14} className="mr-1" /> CSV
          </Button>
          <Button variant="outline" size="sm" className="border-border/50 text-sm" onClick={() => handleExport("json")}>
            <Download size={14} className="mr-1" /> JSON
          </Button>
        </div>
      </div>

      <motion.div initial={{ opacity: 0, y: 12 }} animate={{ opacity: 1, y: 0 }} transition={{ duration: 0.3 }} className="mb-6">
        <div className="flex flex-col md:flex-row gap-3">
          <div className="flex-1 relative">
            <Search size={16} className="absolute left-3 top-1/2 -translate-y-1/2 text-muted-foreground" />
            <Input
              placeholder="Search by ID, server, content or indicator..."
              value={searchTerm}
              onChange={(e) => {
                setSearchTerm(e.target.value);
                setCurrentPage(1);
              }}
              className="pl-9 bg-background/50 border-border/50"
            />
          </div>
          <Select value={riskFilter} onValueChange={(v) => { setRiskFilter(v); setCurrentPage(1); }}>
            <SelectTrigger className="w-full md:w-48 bg-background/50 border-border/50">
              <SelectValue placeholder="Risk Level" />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="all">All Risk Levels</SelectItem>
              <SelectItem value="SAFE">Safe</SelectItem>
              <SelectItem value="LOW RISK">Low</SelectItem>
              <SelectItem value="MEDIUM RISK">Medium</SelectItem>
              <SelectItem value="HIGH RISK">High</SelectItem>
            </SelectContent>
          </Select>
          <Select value={decisionFilter} onValueChange={(v) => { setDecisionFilter(v); setCurrentPage(1); }}>
            <SelectTrigger className="w-full md:w-48 bg-background/50 border-border/50">
              <SelectValue placeholder="Decision" />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="all">All Decisions</SelectItem>
              <SelectItem value="allowed">Allowed</SelectItem>
              <SelectItem value="warning">Warning</SelectItem>
              <SelectItem value="blocked">Blocked</SelectItem>
            </SelectContent>
          </Select>
        </div>
      </motion.div>

      <Card className="bg-card/60 border-border/50">
        <CardContent className="p-0">
          {history.length === 0 ? (
            <div className="p-10 text-center">
              <p className="text-sm text-muted-foreground mb-4">No analyses recorded yet.</p>
              <Link href="/analyze">
                <Button className="bg-teal text-background hover:bg-teal/90">
                  <ScanSearch size={16} className="mr-2" /> Analyze an interaction
                </Button>
              </Link>
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                <thead>
                  <tr className="border-b border-border/50 bg-background/30 text-left text-xs font-semibold text-muted-foreground uppercase tracking-wider">
                    <th className="px-4 py-3">Time</th>
                    <th className="px-4 py-3">Decision</th>
                    <th className="px-4 py-3">Threat Type</th>
                    <th className="px-4 py-3">Risk</th>
                    <th className="px-4 py-3">Server</th>
                    <th className="px-4 py-3">Content</th>
                  </tr>
                </thead>
                <tbody>
                  {paginatedLogs.map((log) => (
                    <tr key={log.id} onClick={() => setSelected(log)} className="border-b border-border/30 hover:bg-accent/20 transition-colors cursor-pointer">
                      <td className="px-4 py-3 font-mono text-xs text-muted-foreground whitespace-nowrap">{new Date(log.timestamp).toLocaleString()}</td>
                      <td className="px-4 py-3">
                        {log.decision === "allowed" ? (
                          <span className="flex items-center gap-1.5 text-xs font-medium text-teal"><CheckCircle2 size={14} /> Allowed</span>
                        ) : log.decision === "blocked" ? (
                          <span className="flex items-center gap-1.5 text-xs font-medium text-crimson"><XCircle size={14} /> Blocked</span>
                        ) : (
                          <span className="flex items-center gap-1.5 text-xs font-medium text-amber"><AlertTriangle size={14} /> Warning</span>
                        )}
                      </td>
                      <td className="px-4 py-3 text-xs">
                        {log.status !== "SAFE" ? (
                          <Badge variant="outline" className="text-[10px] border-border/50">{log.category}</Badge>
                        ) : (
                          <span className="text-muted-foreground">—</span>
                        )}
                      </td>
                      <td className="px-4 py-3">
                        <Badge
                          className={`text-[10px] font-mono ${
                            log.status === "HIGH RISK"
                              ? "bg-crimson/20 text-crimson border-crimson/30"
                              : log.status === "MEDIUM RISK"
                                ? "bg-amber/20 text-amber border-amber/30"
                                : log.status === "LOW RISK"
                                  ? "bg-yellow-500/20 text-yellow-500 border-yellow-500/30"
                                  : "bg-teal/20 text-teal border-teal/30"
                          }`}
                        >
                          {log.riskScore}
                        </Badge>
                      </td>
                      <td className="px-4 py-3 text-xs text-foreground font-mono whitespace-nowrap">{serverLabel(log.server)}</td>
                      <td className="px-4 py-3 text-xs text-muted-foreground max-w-md truncate">{log.input}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </CardContent>
      </Card>

      {filteredLogs.length > ITEMS_PER_PAGE && (
        <div className="mt-4 flex items-center justify-between">
          <p className="text-xs text-muted-foreground">
            Showing {(page - 1) * ITEMS_PER_PAGE + 1} to {Math.min(page * ITEMS_PER_PAGE, filteredLogs.length)} of {filteredLogs.length}
          </p>
          <div className="flex items-center gap-2">
            <Button variant="outline" size="sm" className="border-border/50" onClick={() => setCurrentPage(page - 1)} disabled={page === 1}>
              <ChevronLeft size={14} />
            </Button>
            <span className="text-xs font-mono text-muted-foreground">
              {page} / {totalPages}
            </span>
            <Button variant="outline" size="sm" className="border-border/50" onClick={() => setCurrentPage(page + 1)} disabled={page === totalPages}>
              <ChevronRight size={14} />
            </Button>
          </div>
        </div>
      )}

      <AuditLogsDetailPanel entry={selected} onClose={() => setSelected(null)} />
    </div>
  );
}
