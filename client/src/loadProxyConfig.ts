import { readFileSync } from "node:fs";
import { ConfigError, parseConfig, type ProxyConfig } from "./proxyConfig";

/** Read and validate the configuration file. Throws ConfigError rather than defaulting. */
export function loadConfig(path: string): ProxyConfig {
  let text: string;
  try {
    text = readFileSync(path, "utf8");
  } catch (e) {
    throw new ConfigError([`${path}: cannot be read (${(e as Error).message})`]);
  }
  let raw: unknown;
  try {
    raw = JSON.parse(text);
  } catch (e) {
    throw new ConfigError([`${path}: is not valid JSON (${(e as Error).message})`]);
  }
  return parseConfig(raw);
}
