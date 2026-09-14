/*
 * DashboardPage — SOC-style security dashboard
 * Every number here is computed from analyses run in this browser (see lib/analysisHistory).
 * Style: Teal = safe/active, Amber = warning, Crimson = critical/danger.
 */
import { motion } from "framer-motion";
import { useEffect, useMemo, useState } from "react";
import { Link } from "wouter";
import {
  ShieldAlert,
  ShieldCheck,
  Ban,
  Server,
  Activity,
  AlertTriangle,
  CheckCircle2,
  XCircle,
  Zap,
  ScanSearch,
  Trash2,
} from "lucide-react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { AreaChart, Area, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer, PieChart, Pie, Cell } from "recharts";
import { clearHistory, serverLabel, useAnalysisHistory, type AnalysisRecord } from "@/lib/analysisHistory";
import { DETECTOR_COUNT } from "../threatEngine";

const fadeUp = {
  initial: { opacity: 0, y: 12 },
  animate: { opacity: 1, y: 0 },
  transition: { duration: 0.3 },
};

const PIE_COLORS = ["#EF4444", "#F59E0B", "#00D4AA", "#F97316", "#94A3B8", "#EAB308"];
const DAY_MS = 24 * 60 * 60 * 1000;

function StatCard({ icon: Icon, value, sub, color }: { icon: React.ElementType; value: string | number; sub: string; color: string }) {
  return (
    <motion.div {...fadeUp}>
      <Card className="bg-card/60 border-border/50 hover:border-teal/20 transition-all duration-300">
        <CardContent className="p-4">
          <div className={`w-8 h-8 rounded-lg flex items-center justify-center mb-2 ${color}`}>
            <Icon size={16} className="text-white" />
          </div>
          <p className="text-xl font-display font-bold text-foreground mb-0.5">{value}</p>
          <p className="text-[11px] text-muted-foreground">{sub}</p>
        </CardContent>
      </Card>
    </motion.div>
  );
}

function TrustScoreGauge({ score }: { score: number }) {
  const circumference = 2 * Math.PI * 40;
  return (
    <div className="relative w-28 h-28 shrink-0">
      <svg className="w-28 h-28 -rotate-90" viewBox="0 0 100 100">
        <circle cx="50" cy="50" r="40" fill="none" stroke="currentColor" strokeWidth="8" className="text-muted" />
        <circle
          cx="50"
          cy="50"
          r="40"
          fill="none"
          stroke={score > 80 ? "#00D4AA" : score > 50 ? "#F59E0B" : "#EF4444"}
          strokeWidth="8"
          strokeLinecap="round"
          strokeDasharray={circumference}
          strokeDashoffset={circumference - (score / 100) * circumference}
          className="transition-all duration-1000"
        />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center">
        <span className="text-2xl font-display font-bold text-foreground">{score}</span>
        <span className="text-[10px] text-muted-foreground uppercase tracking-wider">Trust</span>
      </div>
    </div>
  );
}

function riskBadgeClass(r: AnalysisRecord) {
  return r.status === "HIGH RISK"
    ? "border-crimson/30 text-crimson"
    : r.status === "MEDIUM RISK"
      ? "border-amber/30 text-amber"
      : r.status === "LOW RISK"
        ? "border-yellow-500/30 text-yellow-500"
        : "border-teal/30 text-teal";
}

export default function DashboardPage() {
  const history = useAnalysisHistory();
  const [now, setNow] = useState(() => Date.now());

  useEffect(() => {
    const interval = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(interval);
  }, []);

  const stats = useMemo(() => {
    const nextLocalHour = new Date(now);
    nextLocalHour.setMinutes(60, 0, 0);
    const since = nextLocalHour.getTime() - DAY_MS;
    const today = history.filter((r) => Date.parse(r.timestamp) >= since);
    const flagged = today.filter((r) => r.status !== "SAFE");

    const timeline = Array.from({ length: 12 }, (_, i) => {
      const start = since + i * 2 * 60 * 60 * 1000;
      const inBucket = today.filter((r) => {
        const t = Date.parse(r.timestamp);
        return t >= start && t < start + 2 * 60 * 60 * 1000;
      });
      return {
        time: new Date(start).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }),
        threats: inBucket.filter((r) => r.status !== "SAFE").length,
        blocked: inBucket.filter((r) => r.decision === "blocked").length,
      };
    });

    const byCategory = new Map<string, number>();
    history.filter((r) => r.status !== "SAFE").forEach((r) => byCategory.set(r.category, (byCategory.get(r.category) ?? 0) + 1));
    const totalFlagged = [...byCategory.values()].reduce((a, b) => a + b, 0);
    const distribution = [...byCategory.entries()]
      .sort((a, b) => b[1] - a[1])
      .map(([name, count], i) => ({ name, value: count, pct: Math.round((count / totalFlagged) * 100), color: PIE_COLORS[i % PIE_COLORS.length] }));

    const recent = history.slice(0, 10);
    const avgRecentRisk = recent.length ? recent.reduce((a, r) => a + r.riskScore, 0) / recent.length : 0;
    const riskLevel = !recent.length ? "—" : avgRecentRisk > 60 ? "High" : avgRecentRisk > 30 ? "Medium" : "Low";
    const trust = history.length ? Math.round((history.filter((r) => r.decision === "allowed").length / history.length) * 100) : 100;

    return {
      threatsToday: flagged.length,
      blockedToday: today.filter((r) => r.decision === "blocked").length,
      allowedToday: today.filter((r) => r.decision === "allowed").length,
      servers: new Set(history.map((r) => r.server).filter(Boolean)).size,
      riskLevel,
      timeline,
      distribution,
      trust,
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [history, Math.floor(now / (60 * 60 * 1000))]);

  const lastScan = history[0] ? new Date(history[0].timestamp).toLocaleString() : "never";

  return (
    <div>
      <div className="flex flex-wrap items-center justify-between gap-3 mb-5">
        <div>
          <h1 className="font-display text-2xl font-bold text-foreground">Security Operations Center</h1>
          <p className="text-sm text-muted-foreground mt-1">Computed from {history.length} analyzed interaction{history.length === 1 ? "" : "s"} in this browser</p>
        </div>
        <div className="flex items-center gap-3 text-xs text-muted-foreground">
          <div className="w-2 h-2 rounded-full bg-teal animate-pulse" />
          <span className="font-mono">{new Date(now).toLocaleTimeString()}</span>
          {history.length > 0 && (
            <Button variant="outline" size="sm" className="border-border/50" onClick={() => confirm("Clear all stored analyses?") && clearHistory()}>
              <Trash2 size={14} className="mr-1" /> Clear history
            </Button>
          )}
        </div>
      </div>

      {history.length === 0 && (
        <Card className="bg-card/60 border-border/50 mb-5">
          <CardContent className="p-6 flex flex-col md:flex-row items-center justify-between gap-4">
            <div>
              <p className="font-semibold text-foreground">No interactions analyzed yet</p>
              <p className="text-sm text-muted-foreground">The dashboard fills in as you scan real MCP content — nothing here is pre-populated.</p>
            </div>
            <Link href="/analyze">
              <Button className="bg-teal text-background hover:bg-teal/90">
                <ScanSearch size={16} className="mr-2" /> Analyze an interaction
              </Button>
            </Link>
          </CardContent>
        </Card>
      )}

      <div className="grid grid-cols-2 lg:grid-cols-3 xl:grid-cols-5 gap-3 mb-5">
        <StatCard icon={ShieldAlert} value={stats.threatsToday} sub="Threats (last 24h)" color="bg-crimson" />
        <StatCard icon={Ban} value={stats.blockedToday} sub="Blocked (last 24h)" color="bg-crimson/70" />
        <StatCard icon={ShieldCheck} value={stats.allowedToday} sub="Allowed (last 24h)" color="bg-teal" />
        <StatCard icon={Server} value={stats.servers} sub="MCP servers scanned" color="bg-teal/60" />
        <StatCard icon={Activity} value={stats.riskLevel} sub="Avg risk, last 10 scans" color="bg-amber" />
      </div>

      <div className="grid lg:grid-cols-3 gap-5 mb-5">
        <motion.div {...fadeUp} className="lg:col-span-2">
          <Card className="bg-card/60 border-border/50">
            <CardHeader className="pb-2">
              <CardTitle className="text-sm font-semibold text-foreground flex items-center gap-2">
                <Activity size={16} className="text-teal" />
                Threat Timeline — Last 24h
              </CardTitle>
            </CardHeader>
            <CardContent>
              <ResponsiveContainer width="100%" height={240}>
                <AreaChart data={stats.timeline}>
                  <defs>
                    <linearGradient id="threatGrad" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="0%" stopColor="#EF4444" stopOpacity={0.3} />
                      <stop offset="100%" stopColor="#EF4444" stopOpacity={0} />
                    </linearGradient>
                    <linearGradient id="blockedGrad" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="0%" stopColor="#00D4AA" stopOpacity={0.3} />
                      <stop offset="100%" stopColor="#00D4AA" stopOpacity={0} />
                    </linearGradient>
                  </defs>
                  <CartesianGrid strokeDasharray="3 3" stroke="oklch(0.5 0 0 / 15%)" />
                  <XAxis dataKey="time" tick={{ fill: "#94A3B8", fontSize: 11 }} axisLine={false} tickLine={false} />
                  <YAxis allowDecimals={false} tick={{ fill: "#94A3B8", fontSize: 11 }} axisLine={false} tickLine={false} />
                  <Tooltip contentStyle={{ background: "oklch(0.17 0.01 260)", border: "1px solid oklch(1 0 0 / 10%)", borderRadius: "8px", fontSize: "12px" }} />
                  <Area type="monotone" dataKey="threats" name="Threats" stroke="#EF4444" fill="url(#threatGrad)" strokeWidth={2} />
                  <Area type="monotone" dataKey="blocked" name="Blocked" stroke="#00D4AA" fill="url(#blockedGrad)" strokeWidth={2} />
                </AreaChart>
              </ResponsiveContainer>
              <div className="flex items-center gap-6 mt-3 text-xs">
                <div className="flex items-center gap-2"><div className="w-3 h-0.5 bg-crimson rounded" /> Threats detected</div>
                <div className="flex items-center gap-2"><div className="w-3 h-0.5 bg-teal rounded" /> Blocked</div>
              </div>
            </CardContent>
          </Card>
        </motion.div>

        <motion.div {...fadeUp} className="space-y-5">
          <Card className="bg-card/60 border-border/50">
            <CardHeader className="pb-2">
              <CardTitle className="text-sm font-semibold text-foreground">Threat Distribution</CardTitle>
            </CardHeader>
            <CardContent>
              {stats.distribution.length === 0 ? (
                <p className="text-xs text-muted-foreground py-8 text-center">No threats detected yet.</p>
              ) : (
                <>
                  <ResponsiveContainer width="100%" height={160}>
                    <PieChart>
                      <Pie data={stats.distribution} innerRadius={40} outerRadius={65} dataKey="value" strokeWidth={0}>
                        {stats.distribution.map((entry) => (
                          <Cell key={entry.name} fill={entry.color} />
                        ))}
                      </Pie>
                      <Tooltip contentStyle={{ background: "oklch(0.17 0.01 260)", border: "1px solid oklch(1 0 0 / 10%)", borderRadius: "8px", fontSize: "12px" }} />
                    </PieChart>
                  </ResponsiveContainer>
                  <div className="space-y-1.5 mt-2">
                    {stats.distribution.map((d) => (
                      <div key={d.name} className="flex items-center justify-between text-xs">
                        <div className="flex items-center gap-2">
                          <div className="w-2 h-2 rounded-full" style={{ backgroundColor: d.color }} />
                          <span className="text-muted-foreground">{d.name}</span>
                        </div>
                        <span className="font-mono text-foreground">{d.pct}%</span>
                      </div>
                    ))}
                  </div>
                </>
              )}
            </CardContent>
          </Card>

          <Card className="bg-card/60 border-border/50">
            <CardContent className="p-4">
              <div className="flex items-center gap-5">
                <TrustScoreGauge score={stats.trust} />
                <div>
                  <p className="text-sm font-semibold text-foreground mb-1">Interaction Trust</p>
                  <p className="text-xs text-muted-foreground leading-relaxed">Share of all analyzed interactions that were allowed.</p>
                </div>
              </div>
            </CardContent>
          </Card>
        </motion.div>
      </div>

      <div className="grid lg:grid-cols-3 gap-5">
        <motion.div {...fadeUp} className="lg:col-span-2">
          <Card className="bg-card/60 border-border/50">
            <CardHeader className="pb-2">
              <CardTitle className="text-sm font-semibold text-foreground flex items-center gap-2">
                <Zap size={16} className="text-teal" />
                Recent Activity
              </CardTitle>
            </CardHeader>
            <CardContent>
              {history.length === 0 ? (
                <p className="text-xs text-muted-foreground py-8 text-center">Analyses you run will appear here.</p>
              ) : (
                <div className="space-y-1.5 max-h-[340px] overflow-y-auto">
                  {history.slice(0, 12).map((r) => (
                    <Link key={r.id} href={`/threat-report?id=${r.id}`}>
                      <div className="flex items-center gap-3 px-3 py-2 rounded-lg hover:bg-accent/30 transition-colors cursor-pointer">
                        <span className="text-[11px] font-mono text-muted-foreground w-[72px] shrink-0">{new Date(r.timestamp).toLocaleTimeString()}</span>
                        {r.decision === "blocked" ? (
                          <XCircle size={14} className="text-crimson shrink-0" />
                        ) : r.decision === "warning" ? (
                          <AlertTriangle size={14} className="text-amber shrink-0" />
                        ) : (
                          <CheckCircle2 size={14} className="text-teal shrink-0" />
                        )}
                        <div className="flex-1 min-w-0">
                          <p className="text-[11px] text-foreground truncate">
                            <span className="font-medium">{serverLabel(r.server)}</span>
                            <span className="text-muted-foreground"> · {r.input.slice(0, 80)}</span>
                          </p>
                          {r.status !== "SAFE" && <p className="text-[10px] text-muted-foreground truncate">{r.signals[0]?.name}</p>}
                        </div>
                        <Badge variant="outline" className={`text-[10px] shrink-0 ${riskBadgeClass(r)}`}>
                          {r.riskScore}
                        </Badge>
                      </div>
                    </Link>
                  ))}
                </div>
              )}
            </CardContent>
          </Card>
        </motion.div>

        <motion.div {...fadeUp}>
          <Card className="bg-card/60 border-border/50">
            <CardHeader className="pb-2">
              <CardTitle className="text-sm font-semibold text-foreground flex items-center gap-2">
                <Activity size={16} className="text-teal" />
                Engine
              </CardTitle>
            </CardHeader>
            <CardContent className="space-y-3">
              {[
                { label: "Detector families", value: String(DETECTOR_COUNT) },
                { label: "Payload decoding", value: "base64 · URL · hex · entities" },
                { label: "Context-aware scoring", value: "5 MCP server profiles" },
                { label: "Stored analyses", value: String(history.length) },
                { label: "Last scan", value: lastScan },
              ].map((item) => (
                <div key={item.label} className="flex items-center justify-between gap-3">
                  <div className="flex items-center gap-2">
                    <div className="w-1.5 h-1.5 rounded-full bg-teal" />
                    <span className="text-xs text-foreground">{item.label}</span>
                  </div>
                  <span className="text-[11px] font-mono text-muted-foreground text-right">{item.value}</span>
                </div>
              ))}
            </CardContent>
          </Card>
        </motion.div>
      </div>
    </div>
  );
}
