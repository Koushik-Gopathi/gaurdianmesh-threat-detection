import path from "node:path";
import { defineConfig } from "vitest/config";

// Kept separate from vite.config.ts so tests don't load the Manus dev-server plugins.
export default defineConfig({
  resolve: {
    alias: {
      "@": path.resolve(import.meta.dirname, "client", "src"),
      "@shared": path.resolve(import.meta.dirname, "shared"),
    },
  },
  test: {
    include: ["tests/**/*.test.ts"],
    environment: "node",
  },
});
