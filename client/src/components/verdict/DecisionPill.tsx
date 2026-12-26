import { AlertTriangle, ShieldCheck, ShieldX } from "lucide-react";
import type { Decision } from "@/threatEngine";
import { decisionStyle } from "@/lib/riskStyle";

const ICONS = { blocked: ShieldX, warning: AlertTriangle, allowed: ShieldCheck } as const;

export function DecisionPill({ decision }: { decision: Decision }) {
  const { label, cls } = decisionStyle(decision);
  const Icon = ICONS[decision];
  return (
    <span className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1 text-xs font-semibold ${cls}`}>
      <Icon size={13} /> {label}
    </span>
  );
}
