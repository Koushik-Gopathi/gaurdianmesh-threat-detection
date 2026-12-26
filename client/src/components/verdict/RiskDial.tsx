import { motion } from "framer-motion";
import type { RiskStatus } from "@/threatEngine";
import { riskStyle } from "@/lib/riskStyle";

export function RiskDial({ score, status }: { score: number; status: RiskStatus }) {
  const r = 52;
  const c = 2 * Math.PI * r;
  return (
    <div className="relative h-[132px] w-[132px] shrink-0">
      <svg viewBox="0 0 132 132" className="h-full w-full -rotate-90">
        <circle cx="66" cy="66" r={r} fill="none" stroke="currentColor" strokeWidth="10" className="text-muted" />
        <motion.circle
          cx="66"
          cy="66"
          r={r}
          fill="none"
          stroke={riskStyle(status).stroke}
          strokeWidth="10"
          strokeLinecap="round"
          strokeDasharray={c}
          animate={{ strokeDashoffset: c - (score / 100) * c }}
          transition={{ duration: 0.45, ease: "easeOut" }}
        />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center">
        <span className="font-display text-4xl font-bold tabular-nums text-foreground">{score}</span>
        <span className="text-[10px] uppercase tracking-widest text-muted-foreground">risk</span>
      </div>
    </div>
  );
}
