import type { ReactNode } from "react";
import { Link } from "wouter";
import { ScanSearch, type LucideIcon } from "lucide-react";
import { Button } from "@/components/ui/button";

/** Shared empty state: says what will appear here and offers a way to get there. */
export function EmptyState({
  icon: Icon,
  title,
  message,
  actionLabel = "Analyze an interaction",
  actionHref = "/analyze",
  children,
}: {
  icon?: LucideIcon;
  title: string;
  message: string;
  actionLabel?: string;
  actionHref?: string;
  children?: ReactNode;
}) {
  return (
    <div className="flex flex-col items-center gap-4 p-8 text-center sm:p-10">
      {Icon && <Icon size={32} className="text-muted-foreground/40" aria-hidden="true" />}
      <div>
        <p className="font-semibold text-foreground">{title}</p>
        <p className="mx-auto mt-1 max-w-md text-sm text-muted-foreground">{message}</p>
      </div>
      {children}
      <Link href={actionHref}>
        <Button className="bg-teal text-background hover:bg-teal/90 focus-visible:ring-2 focus-visible:ring-teal/50">
          <ScanSearch size={16} className="mr-2" /> {actionLabel}
        </Button>
      </Link>
    </div>
  );
}
