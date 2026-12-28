/* The UI's view of the MCP server list: the shared ids and labels, each with its icon. */
import { Code2, Database, Folder, Mail, MessageSquare, type LucideIcon } from "lucide-react";
import { MCP_SERVER_IDS, MCP_SERVER_LABELS, type McpServer } from "@/lib/mcpServers";

const ICONS: Record<McpServer, LucideIcon> = {
  github: Code2,
  gmail: Mail,
  database: Database,
  filesystem: Folder,
  slack: MessageSquare,
};

export const MCP_SERVER_OPTIONS = MCP_SERVER_IDS.map((id) => ({ id, label: MCP_SERVER_LABELS[id], icon: ICONS[id] }));
