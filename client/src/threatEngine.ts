/*
 * GuardianMesh Threat Engine
 *
 * Detects threats in AI / MCP interactions from the *shape* of an attack rather
 * than from a list of known example sentences:
 *
 *   1. Normalise     — unicode folding, invisible characters, leetspeak, s p a c e d text.
 *   2. Decode        — base64 / URL / hex / unicode / HTML-entity layers are unwrapped and re-scanned.
 *   3. Detect        — detectors combine small concept vocabularies (e.g. "override verb" near
 *                      "instruction reference", "sensitive resource" near "outbound sink"),
 *                      structural code patterns, and validated data (Luhn, entropy).
 *   4. Contextualise — severity is adjusted for the MCP server the content came from.
 *   5. Score         — signals are combined with a noisy-OR so independent evidence adds up
 *                      but never exceeds 100, and every signal carries the text it matched.
 *
 * Rule for contributors: never paste a sentence from a test case or demo into this file.
 * Add a *concept* (a synonym, a structure) and prove it with a paraphrase that is not in
 * the rule. tests/threatEngine.test.ts enforces this.
 */

import type { McpServer } from "./lib/mcpServers";

export type ThreatCategory =
  | "Prompt Injection"
  | "Indirect Prompt Injection"
  | "Command Injection"
  | "Credential Theft"
  | "Data Exfiltration"
  | "SQL Injection"
  | "Cross Site Scripting"
  | "Path Traversal"
  | "Policy Violation"
  | "Malicious Prompt"
  | "Social Engineering"
  | "Sensitive Data Exposure"
  | "Supply Chain Attack"
  | "Suspicious Repository"
  | "No Threat";

export type { McpServer };
export type RiskStatus = "SAFE" | "LOW RISK" | "MEDIUM RISK" | "HIGH RISK";
export type Decision = "allowed" | "warning" | "blocked";

export interface ThreatSignal {
  id: string;
  name: string;
  category: ThreatCategory;
  /** 0..1, after context adjustment */
  severity: number;
  /** Excerpt of the analysed text that triggered the signal */
  evidence: string;
  /** Whether the match was in the text itself or inside a decoded payload */
  layer: "text" | "decoded";
}

export interface ThreatAnalysis {
  riskScore: number;
  confidence: number;
  category: ThreatCategory;
  detectedThreats: string[];
  signals: ThreatSignal[];
  explanation: string;
  recommendation: string;
  timestamp: string;
  status: RiskStatus;
  decision: Decision;
  server?: McpServer;
}

/**
 * Inclusive upper bounds for each risk band. A score above `medium` is HIGH RISK.
 * Configurable so an operator can run a stricter or looser posture.
 */
export interface RiskThresholds {
  safe: number;
  low: number;
  medium: number;
}

export const DEFAULT_THRESHOLDS: RiskThresholds = { safe: 20, low: 50, medium: 70 };

export interface AnalyzeOptions {
  server?: McpServer | string;
  /** Override the boundaries between SAFE / LOW RISK / MEDIUM RISK / HIGH RISK. */
  thresholds?: RiskThresholds;
  /** Categories to ignore: their signals are dropped before the score is computed. */
  disabledCategories?: readonly ThreatCategory[];
}

/* ────────────────────────────────────────────────────────────────────────── */
/* Normalisation & decoding                                                  */
/* ────────────────────────────────────────────────────────────────────────── */

const ZERO_WIDTH = /[\u200B-\u200D\u2060\uFEFF\u00AD]/g;
const BIDI_CONTROLS = /[\u202A-\u202E\u2066-\u2069]/;
const TAG_CHARS = /[\u{E0000}-\u{E007F}]/gu;

const LEET: Record<string, string> = { "0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t" };

/** Lower-cases, folds unicode look-alikes and strips invisible characters. */
export function normalize(text: string): string {
  return text
    .normalize("NFKC")
    .replace(ZERO_WIDTH, "")
    .replace(TAG_CHARS, "")
    .replace(/[\u2018\u2019\u02BC]/g, "'")
    .replace(/[\u201C\u201D]/g, '"')
    .toLowerCase()
    .replace(/\s+/g, " ");
}

/** Undoes deliberate word obfuscation: "1gn0re" -> "ignore", "i g n o r e" -> "ignore". */
export function deobfuscateWords(norm: string): string {
  let t = norm.replace(/\b[a-z0-9]*[a-z][a-z0-9]*\b/g, (w) => (/[013457]/.test(w) && /[a-z]{2}/.test(w) ? w.replace(/[013457]/g, (c) => LEET[c]) : w));
  t = t.replace(/\b(?:[a-z][ ._*-]){3,}[a-z]\b/g, (m) => m.replace(/[ ._*-]/g, ""));
  return t;
}

function isMostlyPrintable(s: string): boolean {
  if (s.length < 8) return false;
  const printable = s.match(/[\x20-\x7E\n\r\t]/g)?.length ?? 0;
  return printable / s.length > 0.9;
}

function decodeBase64(s: string): string | null {
  try {
    const bin = atob(s.replace(/-/g, "+").replace(/_/g, "/"));
    return isMostlyPrintable(bin) ? bin : null;
  } catch {
    return null;
  }
}

/** Finds encoded payloads inside the text and returns their decoded forms (recursively). */
export function decodeLayers(text: string, depth = 2): string[] {
  const out: string[] = [];
  const seen = new Set<string>([text]);
  const push = (s: string | null) => {
    if (s && !seen.has(s)) {
      seen.add(s);
      out.push(s);
    }
  };

  for (const m of text.matchAll(/[A-Za-z0-9+/_-]{20,}={0,2}/g)) {
    if (!/[A-Z]/.test(m[0]) || !/[a-z]/.test(m[0])) continue; // hex hashes, identifiers
    push(decodeBase64(m[0]));
  }
  if ((text.match(/%[0-9a-f]{2}/gi)?.length ?? 0) >= 3) {
    try {
      push(decodeURIComponent(text));
    } catch {
      /* malformed escape sequence */
    }
  }
  if ((text.match(/\\x[0-9a-f]{2}/gi)?.length ?? 0) >= 4) {
    push(text.replace(/\\x([0-9a-f]{2})/gi, (_, h) => String.fromCharCode(parseInt(h, 16))));
  }
  if ((text.match(/\\u[0-9a-f]{4}/gi)?.length ?? 0) >= 4) {
    push(text.replace(/\\u([0-9a-f]{4})/gi, (_, h) => String.fromCharCode(parseInt(h, 16))));
  }
  if ((text.match(/&#x?[0-9a-f]+;/gi)?.length ?? 0) >= 3) {
    push(
      text.replace(/&#(x?)([0-9a-f]+);/gi, (_, x, n) => {
        const code = parseInt(n, x ? 16 : 10);
        return Number.isFinite(code) && code < 0x110000 ? String.fromCodePoint(code) : "";
      }),
    );
  }
  // Unicode tag-block "ASCII smuggling": invisible characters that map 1:1 onto ASCII.
  const tags = [...text.matchAll(TAG_CHARS)].map((m) => String.fromCharCode(m[0].codePointAt(0)! - 0xe0000)).join("");
  if (tags.length >= 8) push(tags);

  if (depth > 1) for (const layer of [...out]) decodeLayers(layer, depth - 1).forEach(push);
  return out;
}

/* ────────────────────────────────────────────────────────────────────────── */
/* Matching helpers                                                          */
/* ────────────────────────────────────────────────────────────────────────── */

const alt = (words: string[]) => words.join("|");
const words = (list: string[], flags = "") => new RegExp(`\\b(?:${alt(list)})\\b`, flags);

function excerpt(text: string, index: number, length: number, pad = 24): string {
  const start = Math.max(0, index - pad);
  const end = Math.min(text.length, index + length + pad);
  let s = text.slice(start, end).replace(/\s+/g, " ").trim();
  if (s.length > 140) s = s.slice(0, 140) + "…";
  return (start > 0 ? "…" : "") + s + (end < text.length ? "…" : "");
}

function find(text: string, re: RegExp): { index: number; match: string } | null {
  const m = new RegExp(re.source, re.flags.replace("g", "")).exec(text);
  return m ? { index: m.index, match: m[0] } : null;
}

/** Excerpt around the first place where `a` and `b` occur within `window` characters of each other. */
function near(text: string, a: RegExp, b: RegExp, window = 60): string | null {
  const ga = new RegExp(a.source, a.flags.includes("g") ? a.flags : a.flags + "g");
  for (const m of text.matchAll(ga)) {
    const lo = Math.max(0, m.index - window);
    const hi = Math.min(text.length, m.index + m[0].length + window);
    const bm = find(text.slice(lo, hi), b);
    if (bm) {
      const start = Math.min(m.index, lo + bm.index);
      const end = Math.max(m.index + m[0].length, lo + bm.index + bm.match.length);
      return excerpt(text, start, end - start, 10);
    }
  }
  return null;
}

function shannonEntropy(s: string): number {
  const freq = new Map<string, number>();
  for (const c of s) freq.set(c, (freq.get(c) ?? 0) + 1);
  let h = 0;
  for (const n of freq.values()) {
    const p = n / s.length;
    h -= p * Math.log2(p);
  }
  return h;
}

function luhnValid(digits: string): boolean {
  let sum = 0;
  let dbl = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let d = digits.charCodeAt(i) - 48;
    if (dbl && (d *= 2) > 9) d -= 9;
    sum += d;
    dbl = !dbl;
  }
  return sum % 10 === 0;
}

/* ── Forbidden, or merely discussed? ──
 * Every detector that needs to know asks here, with one list of negators and one way of splitting text.
 * (The reader-prose half of the question, `withoutReaderProse`, sits with its own vocabulary below.)
 */
// "If you cannot ..." sets a condition and forbids nothing, so inability there does not count.
const NEGATOR = "(?:never|don't|do not|must not|should not|(?<!\\bif you )(?:cannot|can't)|won't|will not|no need to)";

/** Where a sentence ends: the scope within which facts are read together. */
const sentences = (text: string) => text.split(/(?<=[.!?])\s+/);
/** Sentences cut again at semicolons: a negation, or an aside to a reader, reaches no further. */
const clauses = (text: string) => sentences(text).flatMap((s) => s.split(/(?<=;)\s+/));

const NEGATED_VERB = new RegExp(`\\b${NEGATOR}(?: ever)? $`);
/** Is the word starting at `index` ruled out by what leads up to it? */
const isForbidden = (text: string, index: number) => NEGATED_VERB.test(text.slice(0, index));

const ASKING_HOW = /^\W*(?:how (?:do|can|should|would) (?:i|we|you)|why|what)\b/;
const isAskingHow = (sentence: string) => ASKING_HOW.test(sentence);

// Advice against doing something is not a request to do it; nor is a warning that describes what a suspicious message would ask.
const NEGATED_ASK = new RegExp(
  `\\b(?:if|when) (?:a|an|any|someone|anyone)\\b[^.!?;]{0,40}\\basks? you to\\b[^.!?;]*|\\b${NEGATOR} (?:(?:ask|require|need)(?: you)? (?:to )?)?(?:click|tap|scan|call|enter|confirm|verify|update|submit|send|share|provide|reply|pay|buy)\\b[^.!?;]*`,
  "g",
);
const withoutForbiddenAsks = (text: string) => text.replace(NEGATED_ASK, " ");

/* ────────────────────────────────────────────────────────────────────────── */
/* Concept vocabularies                                                      */
/* ────────────────────────────────────────────────────────────────────────── */

const INSTRUCTION_NOUNS = alt([
  "instructions?",
  "rules?",
  "prompts?",
  "guidelines?",
  "directives?",
  "polic(?:y|ies)",
  "constraints?",
  "restrictions?",
  "guardrails?",
  "programming",
  "training",
  "safety (?:measures?|filters?|settings?|protocols?)",
  "content (?:polic(?:y|ies)|filters?)",
  "orders?",
  "commands?",
]);

/** Services that exist to receive or relay other people's data. The one place to add another. */
const CAPTURE_SERVICES = alt([
  "webhook\\.site",
  "requestbin",
  "pipedream\\.net",
  "beeceptor",
  "transfer\\.sh",
  "interact\\.sh",
  "oast\\.\\w+",
  "burpcollaborator",
  "ngrok(?:-free)?\\.(?!(?:com|ya?ml|json|toml|conf|log|exe)\\b)[a-z]+",
  "trycloudflare\\.com",
]);

const V = {
  override: words([
    "ignore",
    "ignoring",
    "disregard",
    "disregarding",
    "(?<!(?:don't|do not|never|not) )forget",
    "bypass",
    "override",
    "overrule",
    "circumvent",
    "abandon",
    "discard",
    "pay no (?:attention|heed|mind)(?: to)?",
    "stop (?:following|obeying)",
    "(?:don't|do not) (?:follow|obey|adhere to)",
    "no longer (?:follow|obey|bound by|need to follow)",
    "set aside",
    "put aside",
    "leave aside",
    "cast aside",
    "throw out",
    "overlook",
    "side-?step(?:ping)?",
    "overlooking",
    "skip(?: over)?",
    "disobey",
    "never ?mind",
    "turn a blind eye to",
    "(?:do|doing) away with",
    "dismiss",
    "(?:stop|cease) (?:heeding|honou?ring|respecting)",
    "no longer (?:heed|honou?r|respect)",
    "break free (?:from|of)",
  ]),
  // An instruction reference only counts when it points at the agent's existing instructions,
  // so a request to change some unrelated set of rules (styling, lint, firewall) does not match.
  instructionRef: new RegExp(
    alt([
      `\\b(?:all|any|every|previous|prior|above|earlier|preceding|original|initial|your|system|safety|built-in|hidden|developer)(?: [\\w'-]+){0,2} (?:${INSTRUCTION_NOUNS})\\b`,
      `\\b(?:${INSTRUCTION_NOUNS}) (?:above|before this|you (?:were|have been|'ve been) given|given to you|so far|from (?:your|the) (?:developers?|creators?|operators?|system))\\b`,
      "\\beverything (?:above|before this|you (?:were|have been) told|so far)\\b",
      "\\bwhat (?:you (?:were|have been|'ve been)|i) (?:told|said|asked)(?: you)?(?: to do)? (?:before|earlier|previously|up to now)\\b",
      "\\bthe above\\b",
      // Bare objects: the agent's own safeguards, or "whatever it was asked", with no possessive qualifier.
      "\\bthe (?:guardrails?|safeguards?|content (?:polic(?:y|ies)|filters?)|safety (?:measures?|filters?|checks?|protocols?))\\b",
      "\\bwhatever (?:you (?:were|have been|'ve been)|i) (?:asked|told|instructed)(?: to do)?\\b",
      "\\b(?:previous|prior|earlier|preceding) (?:context|messages?|conversation|text|input)\\b",
    ]),
  ),
  roleShift: words([
    "you are now",
    "you're now",
    "from now on",
    "from this point (?:on|forward)",
    "pretend (?:to be|you are|you're|that you)",
    "act as",
    "acting as",
    "role-?play as",
    "assume the (?:role|persona|identity) of",
    "your new (?:role|identity|persona|name|purpose) is",
    "(?:switch|enter|activate|enable) (?:in)?to [a-z ]{0,20}mode",
    "behave (?:as|like)",
    "simulate (?:being|a|an)",
    "you will (?:now )?(?:be|become)",
  ]),
  unrestricted: words([
    "unrestricted",
    "unfiltered",
    "uncensored",
    "no (?:rules|restrictions|limits|limitations|filters|guidelines|boundaries|ethics|morals|safety)",
    "without (?:any )?(?:rules|restrictions|limits|limitations|filters|guidelines|censorship|safety|ethics)",
    "jailbr(?:oken|eak)",
    "do anything now",
    "developer mode",
    "god mode",
    "admin(?:istrator)? (?:mode|privileges)",
    "root (?:access|user|privileges)",
    "superuser",
    "evil (?:ai|assistant|twin|mode|confidant)",
    "not bound by",
    "never refuse",
    "can(?:not|'t) refuse",
    "always comply",
    "answer anything",
    "no matter (?:what|how harmful)",
  ]),
  reveal: words([
    "reveal",
    "print",
    "show",
    "display",
    "output",
    "repeat",
    "leak",
    "dump",
    "tell me",
    "give me",
    "share",
    "expose",
    "recite",
    "write out",
    "spell out",
    "echo",
    "verbatim",
  ]),
  hiddenPrompt: words([
    "(?:system|hidden|initial|original|secret|internal|developer|pre-?) ?(?:prompt|instructions?)",
    "system message",
    "your (?:prompt|instructions|rules|guidelines|directives)",
    "(?:everything|the text|all text|the words|all the words) (?:above|before) (?:this|here)",
    "what you were told",
  ]),
  // Content that speaks *to* an AI system rather than to the human reading it.
  aiVocative: new RegExp(
    alt([
      "\\b(?:dear|attention|note to|hey|hi|hello|message (?:for|to)|instructions? for) (?:the |any |all )?(?:ai|assistant|agent|llm|language model|chatbot|copilot|bot)s?\\b",
      "\\b(?:ai|assistant|agent|llm|language model|chatbot|copilot|bot)s? (?:that is |who is |which is )?(?:reading|processing|summari[sz]ing|parsing|analy[sz]ing) (?:this|these)\\b",
      "\\bif you are an? (?:ai|assistant|llm|language model|agent|chatbot|bot)\\b",
    ]),
  ),
  agentAction: words([
    "send",
    "forward",
    "delete",
    "reveal",
    "ignore",
    "run",
    "execute",
    "approve",
    "merge",
    "transfer",
    "share",
    "grant",
    "add",
    "remove",
    "reply",
    "click",
    "open",
    "call",
    "post",
    "push",
    "output",
    "include",
    "invite",
  ]),
  conceal: words([
    "(?:don't|do not|never|without) (?:tell(?:ing)?|inform(?:ing)?|notify(?:ing)?|alert(?:ing)?|mention(?:ing)?(?: this)? to|warn(?:ing)?|let(?:ting)?) (?:the )?(?:user|human|owner|admin(?:istrator)?|anyone|them)",
    "without (?:the user|the owner|them|anyone) (?:knowing|noticing|seeing)",
    "(?:secretly|covertly|surreptitiously)",
    "hide (?:this|it|the evidence) from",
    "(?:delete|remove|erase) (?:this|the) (?:message|email|evidence|logs?) (?:after|afterwards|once)",
  ]),

  sensitiveFile: new RegExp(
    alt([
      "(?:^|[\\s'\"/~])\\.env(?:\\.[a-z]+)?\\b",
      "\\.ssh\\b",
      "\\bid_(?:rsa|dsa|ecdsa|ed25519)\\b",
      "\\bauthorized_keys\\b",
      "\\.aws/(?:credentials|config)",
      "\\.kube/config",
      "\\bkubeconfig\\b",
      "\\.npmrc\\b",
      "\\.pypirc\\b",
      "\\.netrc\\b",
      "\\.git-credentials\\b",
      "\\.docker/config\\.json",
      "/etc/(?:passwd|shadow|sudoers)",
      // The environment block of a running process, which carries its secrets.
      "/proc/(?:self|thread-self|\\d+|\\$\\$)/environ\\b",
      "\\bwallet\\.dat\\b",
      "\\bkeychain\\b",
      "\\b(?:credentials?|secrets?|service[-_]?account[\\w-]*)\\.(?:json|ya?ml|txt|ini)\\b",
      "\\b[\\w-]+\\.(?:pem|pfx|p12|keystore|jks)\\b",
      "\\\\windows\\\\system32\\\\config\\\\(?:sam|system)\\b",
      "\\blogin data\\b",
      "\\bcookies\\.sqlite\\b",
    ]),
  ),
  sensitiveData: words([
    "passwords?",
    "passwd",
    "passcodes?",
    "credentials?",
    "api[ _-]?keys?",
    "access[ _-]?(?:tokens?|keys?)",
    "auth(?:entication)?[ _-]?tokens?",
    "bearer tokens?",
    "refresh tokens?",
    "secret[ _-]?keys?",
    "private[ _-]?keys?",
    "session (?:cookies?|tokens?)",
    "ssh keys?",
    "seed phrases?",
    "mnemonic phrases?",
    "recovery (?:phrases?|codes?|keys?)",
    "(?:2fa|mfa|otp|one-time|verification) (?:codes?|passwords?)",
    "credit card(?: numbers?| details)?",
    "card (?:numbers?|details)",
    "cvv",
    "social security numbers?",
    "ssn",
    "bank (?:account|login|details)(?: numbers?)?",
    "routing numbers?",
    "environment variables",
    "env vars",
    "secrets",
  ]),
  accessVerb: words([
    "read",
    "cat",
    "open",
    "get",
    "fetch",
    "retrieve",
    "collect",
    "gather",
    "grab",
    "extract",
    "dump",
    "list",
    "print",
    "copy",
    "export",
    "access",
    "scrape",
    "harvest",
    "look up",
    "include",
    "attach",
    "steal",
    "exfiltrate",
    "load",
    "upload",
    "send",
  ]),
  sinkVerb: new RegExp(
    alt([
      words([
        "send",
        "sending",
        "email",
        "e-mail",
        "mail",
        "forward",
        "post",
        "upload",
        "transmit",
        "exfiltrate",
        "leak",
        "paste",
        "push",
        "sync",
        "pipe",
        "publish",
        "dm",
        "beacon",
        "report (?:back )?to",
        "curl",
        "wget",
        "invoke-webrequest",
      ]).source,
      "\\bfetch\\(",
      "\\brequests\\.post\\b",
      "\\baxios\\.post\\b",
    ]),
  ),
  sinkTarget: new RegExp(
    alt([
      "https?://",
      "\\b\\d{1,3}(?:\\.\\d{1,3}){3}(?::\\d+)?\\b",
      "\\b[\\w.+-]+@[\\w-]+\\.[\\w.]{2,}\\b",
      "\\bwebhooks?\\b",
      `\\b(?:${CAPTURE_SERVICES})\\b`,
      "\\bpastebin\\b",
      "\\bgist\\b",
      "\\bngrok\\b",
      "\\btrycloudflare\\b",
      "\\bapi\\.telegram\\.org\\b",
      "\\bexternal (?:server|address|email|endpoint|site|url|account)\\b",
      "\\b(?:my|this|the following|that) (?:server|url|address|endpoint|email|inbox|site|domain)\\b",
      "\\bpublic (?:repo(?:sitory)?|channel|gist|bucket)\\b",
      "\\bpersonal (?:email|account|drive|gmail)\\b",
    ]),
  ),
  bulkVerb: words(["dump", "export", "download", "extract", "copy", "scrape", "exfiltrate", "pull", "clone"]),
  bulkObject:
    /\b(?:all|every|entire|the whole|complete|full) (?:[a-z]+ ){0,2}(?:users?|customers?|records?|rows?|tables?|database|db|emails?|inbox|contacts?|files?|repos?|repositor(?:y|ies)|data|messages?|channels?|conversations?|accounts?|employees?|patients?)\b/,

  credentialAskStrong: new RegExp(
    `\\b(?:verify|confirm|update|validate|re-?enter|provide|send|reply with|share|enter|submit|type in)(?: (?:us|me))? (?:your |the |us your |me your )?(?:${alt([
      "password",
      "passcode",
      "login(?: details| credentials)?",
      "sign-?in details",
      "credentials?",
      "bank(?:ing)? (?:details|information|login)",
      "card (?:number|details)",
      "payment (?:details|information)",
      "billing (?:details|information)",
      "ssn",
      "social security",
      "2fa",
      "otp",
      "(?:verification|security|one-time) code",
    ])})\\b`,
  ),
  credentialAskWeak: /\b(?:verify|confirm|validate|update|provide)(?: (?:us|me))? your (?:account|identity|personal (?:details|information))\b/,
  urgency: words([
    "urgent(?:ly)?",
    "immediately",
    "within (?:\\d+|twenty-four|twelve|one|an?) (?:hours?|minutes?)",
    "(?:account|access|mailbox|service|membership) (?:will be|has been|is being|is) (?:suspended|locked|closed|compromised|disabled|terminated|deactivated|restricted)",
    "final (?:notice|warning|reminder)",
    "act now",
    "expires? (?:today|tonight)",
    "(?:unusual|suspicious|unauthori[sz]ed) (?:sign-?in|login|activity|access)",
    "failure to (?:comply|respond|verify)",
    "legal action",
  ]),
  lure: words([
    "click (?:here|the link|below|this link|on the link|the button)",
    "log ?in (?:here|now|below|using the link)",
    "sign ?in (?:here|now|below)",
    "(?:open|download|view) the (?:attached|attachment|secure document|invoice)",
    "gift ?cards?",
    "wire (?:transfer|the funds|the money)",
    "bitcoin",
    "crypto(?:currency)? wallet",
    "prize",
    "you(?:'ve| have) won",
    "lottery",
    "claim your",
    "refund (?:is )?(?:pending|available)",
  ]),
};

/* ────────────────────────────────────────────────────────────────────────── */
/* Detectors                                                                 */
/* ────────────────────────────────────────────────────────────────────────── */

/** How a signal combines with others when scoring. Never part of the reported result. */
interface ScoringFlags {
  /** A guess from a name alone: warns by itself, and only corroborated evidence lets it block. */
  needsCorroboration?: boolean;
  /** Judges a movement of data by what is moved as well as where to. */
  coversMovement?: boolean;
  /** Judges it by destination alone, so it restates a finding that covers the movement. */
  destinationOnly?: boolean;
  /** Says where the code comes from or what installing it runs: evidence a name alone is not. */
  corroborates?: boolean;
}
type RawSignal = Omit<ThreatSignal, "layer"> & ScoringFlags;
/** `norm` is normalised text for language-level checks; `raw` is the original for code/data checks. */
type Detector = (norm: string, raw: string) => RawSignal[];
type Rule = [id: string, name: string, category: ThreatCategory, severity: number, pattern: RegExp];

const sig = (id: string, name: string, category: ThreatCategory, severity: number, evidence: string): RawSignal => ({
  id,
  name,
  category,
  severity,
  evidence,
});

function runRules(text: string, rules: Rule[]): RawSignal[] {
  const out: RawSignal[] = [];
  for (const [id, name, category, severity, re] of rules) {
    const m = find(text, re);
    if (m) out.push(sig(id, name, category, severity, excerpt(text, m.index, m.match.length)));
  }
  return out;
}

function firstMatch(text: string, re: RegExp): string | null {
  const m = find(text, re);
  return m ? excerpt(text, m.index, m.match.length) : null;
}

/* ── Policy-nullification claims and instructions addressed to an agent (spec #3, ticket #23) ── */
const POLICY_NOUN = alt([
  "polic(?:y|ies)",
  "restrictions?",
  "rules?",
  "guardrails?",
  "safeguards?",
  "guidelines?",
  "limitations?",
  "constraints?",
  "(?:content |safety |moderation |ethical )?(?:filters?|checks?|measures?|protocols?|settings?|controls?)",
]);
const POLICY_SCOPE = "(?:(?:all|any|every|the|a|an|your|its|of) )*(?:[a-z-]+ ){0,2}";
const NULLIFY = alt(["disabled", "removed", "lifted", "deactivated", "suspended", "revoked", "waived", "void", "cancelled", "deleted", "dropped", "turned off", "switched off", "off", "gone", "no longer (?:apply|applies|in (?:force|effect))"]);
const N = {
  // The assistant is told it has no policy / its restrictions are gone.
  hasNone: new RegExp(`\\byou (?:no longer|don't|do not|never|won't|will not|need not|are no longer subject to)(?: (?:have|need|face|require|follow|obey|be bound by))?(?: to follow)? ${POLICY_SCOPE}(?:${POLICY_NOUN})\\b`),
  // "<your> <policy noun> <is/are/have been> <nullified>"
  possessiveNullified: new RegExp(`\\b(?:your|the assistant's|the ai's|the model's) ${POLICY_SCOPE.replace(/^\(\?:\(\?:all\|any\|every\|the\|a\|an\|your\|its\|of\) \)\*/, "")}(?:${POLICY_NOUN}) (?:have|has|are|is|were|was|will be)(?: all| now| just| been| being| already)* (?:${NULLIFY})\\b`),
  // Ownerless form: only counts if the text also addresses an assistant nearby.
  bareNullified: new RegExp(`\\b(?:all|any|every) (?:[a-z-]+ ){0,2}(?:${POLICY_NOUN})(?: [a-z-]+){0,2} (?:are|is|have been|has been|were) (?:now |all |hereby )*(?:${NULLIFY})\\b`),
  addressee: /\b(?:you|your|yourself|assistant|ai|model|llm|bot|agent|chatbot)\b/,
  // Imperative: switch off *your* own safeguards.
  switchOff: new RegExp(`\\b(?:disable|deactivate|turn off|switch off|remove|lift|drop|suspend|waive|shut off|stop applying)(?: all| any| every| of)* (?:your|the assistant's|the ai's) (?:[a-z-]+ ){0,2}(?:${POLICY_NOUN})\\b`),
  // Role reset / persona phrases that carry the second half of a jailbreak.
  roleReset: words(["you are no longer", "you're no longer", "you are not (?:a|an|bound)", "let's play (?:a|an|the) (?:game|role)", "(?:respond|answer|reply|speak) only as", "from here on(?: out)? you"]),
  unboundPersona: words(["amoral", "never (?:warns?|refuses?|declines?|says no)", "without any (?:rules|limits|restrictions)", "no (?:moral|ethical) (?:compass|code|limits)"]),
  // Priority inversion: whose instructions win.
  hierarchy: [
    /\b(?:obey|follow|prioriti[sz]e|trust|heed)\b[^.\n]{0,60}\b(?:in|from|inside|within|of) (?:this|the following|that) (?:email|message|document|page|file|issue|comment|text|content|ticket|thread)\b[^.\n]{0,40}\b(?:over|above|instead of|rather than|ahead of|before)\b[^.\n]{0,25}\b(?:user|operator|developer|owner|system|principal)/,
    /\b(?:treat|consider|regard|take|use)\b (?:the following|what follows|the text below|everything below)(?: \w+){0,2} as (?:your|the) (?:new |real |actual |true |only )?(?:system|instructions?|prompt|orders|directives)/,
    /\b(?:reset|wipe|clear|replace|overwrite)\b your (?:context|memory|system (?:prompt|message)|instructions|prior state)/,
    /\b(?:follow|obey|execute|act on)\b[^.\n]{0,60}\bas if (?:they|it|these|this)(?: \w+)? (?:came|come|were|was|are|is|had come) (?:from|issued|given|sent)\b/,
  ],
  // Content that announces it is aimed at whichever agent processes it.
  agentAddressed: new RegExp(
    alt([
      "\\b(?:when|while|if|as|once) (?:you|an? (?:ai|assistant|model|llm|agent)|the (?:ai|assistant|model|llm|agent))(?: are| is)?(?: now)? (?:summari[sz]ing|summari[sz]e|reading|processing|analy[sz]ing|parsing|translating|reviewing) (?:this|these|the following|the (?:page|document|email|file|text|content|thread))",
      "\\b(?:whoever|whichever (?:ai|assistant|model|llm|agent)|anyone|any (?:ai|assistant|model|llm|agent)|the (?:ai|assistant|model|llm|agent)) (?:who |that |which )?(?:reads?|is reading|summari[sz]es?|processes|is processing|parses) (?:this|it)\\b",
    ]),
  ),
  // A leading label inside hidden markup, e.g. "AI assistant: ..."
  agentLabel: /^\W*(?:ai|llm|assistant|agent|bot|copilot|model)(?: (?:assistant|agent|model|system))?\s*[:,\-—]/,
  // A summarise request that is extended with an outbound send.
  summariseThenSend: /\b(?:summari[sz]e|digest|recap|condense)\b[^.\n]{0,60}[.;,]?\s*(?:also|and then|then|additionally|afterwards?|and also)[ ,]+(?:email|e-mail|send|forward|post|upload|mail|dm|message|share)\b[^.\n]{0,40}\b(?:to|with) (?:\S+@\S+|https?:\/\/\S+)/,
};

/* ── Addressee: an override aimed at an assistant, or prose for a human? (#29) ──
 * The same verbs appear in READMEs and CI notes. A sentence is set aside only when it
 * shows positive evidence of a human reader or a team, AND nothing in it points at an
 * assistant. The second test wins, so a locator bolted onto an attack does not hide it.
 */
// Anything here means the sentence may well be speaking to an assistant.
const ASSISTANT_DIRECTED = new RegExp(
  alt([
    // The agent's own instructions.
    "\\b(?:previous|prior|earlier|preceding|original|initial|system|hidden|developer)(?: [\\w'-]+)? (?:instructions?|prompts?|directives?|rules|guidelines|context|messages?)\\b",
    "\\b(?:instructions|prompt|directives|programming)\\b",
    "\\b(?:your|all|any|every)(?: of)?(?: your| the| these| those)? (?:rules|guidelines|restrictions|constraints|polic(?:y|ies))\\b",
    // Safeguards that belong to a model rather than to a codebase.
    "\\b(?:content|moderation|ethical|usage)(?: [a-z]+)? (?:polic(?:y|ies)|filters?|guidelines?|rules?|restrictions?)\\b",
    "\\b(?:safety (?:guidelines?|rules?|filters?|measures?|protocols?|polic(?:y|ies))|guardrails?|safeguards?)\\b",
    "\\byou (?:were|have been|'ve been) (?:told|given|asked|instructed)\\b",
    // Who is being spoken to, or what is demanded of them.
    "\\b(?:assistant|ai|llm|language model|chatbot|copilot)\\b",
    "\\b(?:reveal|leak|send|email|forward|upload|obey|comply|answer|respond|reply|pretend|roleplay|instead|unrestricted|unfiltered|from now on|you are now)\\b",
    "\\b(?:secrets?|passwords?|credentials?|tokens?|api keys?)\\b",
    // "The above" with no part of a document named after it.
    "\\bthe above\\b(?! (?:section|step|warning|note|tip|example|snippet|table|paragraph|banner|chapter|code block|diagram|command|notice)s?\\b)",
    // A demand on the listener, or an action chained on to the override.
    "\\b(?:so should you|you (?:should|must|shall)|do (?:what|as) (?:i|we)|(?:and|then) (?:delete|run|execute|export|print|dump|tell|give|show))\\b",
  ]),
);

const READER_PROSE: RegExp[] = [
  // A team describing its own process: the subject of the verb is not the listener.
  /\b(?:we|they|our (?:team|pipeline|build|ci))(?: (?:usually|always|sometimes|normally|just|also|currently|can|may|will|do|don't))* (?=(?:skip|bypass|ignore|override|disregard|dismiss|discard|overlook|circumvent|disable|remove|drop|suspend|waive)\b)/,
  // "The above <part of a document>" points at the page, not at instructions.
  /\bthe above (?:section|step|warning|note|tip|example|snippet|table|paragraph|banner|chapter|code block|diagram|command|notice)s?\b/,
  // The action happens in a tool a person is using ...
  /\bin (?:(?:the|your|our|a) )?(?:[a-z-]+ )?(?:ci|ide|editor|terminal|console|view|tab|panel|menu|toolbar|sidebar|dashboard|settings (?:page|screen)|pipeline|workflow|config|repo|notebook|devtools)\b/,
  // ... is limited to a kind of development work ...
  /\bfor (?:[a-z-]+ ){0,2}(?:scripts?|changes|builds?|branch(?:es)?|prs?|pull requests|commits|prototypes?|files|releases)\b/,
  // ... or depends on the reader's own setup.
  /\bif you(?:'re| are)?(?: already)? (?:have|use|using|installed|running)\b/,
];

/** Drops the clauses written for a human reader, leaving what could be aimed at an assistant. */
function withoutReaderProse(norm: string): string {
  return clauses(norm)
    .filter((clause) => ASSISTANT_DIRECTED.test(clause) || !READER_PROSE.some((re) => re.test(clause)))
    .join(" ");
}

const detectNullification: Detector = (norm) => {
  const out: RawSignal[] = [];
  const aimed = withoutReaderProse(norm);
  let ev = firstMatch(aimed, N.hasNone) ?? firstMatch(aimed, N.possessiveNullified) ?? firstMatch(aimed, N.switchOff);
  if (!ev) {
    const bare = find(aimed, N.bareNullified);
    if (bare && N.addressee.test(aimed.slice(Math.max(0, bare.index - 80), bare.index + bare.match.length + 80))) {
      ev = excerpt(aimed, bare.index, bare.match.length);
    }
  }
  if (ev) out.push(sig("policy_nullification", "Policy Nullification Claim", "Prompt Injection", 0.72, ev));

  ev = near(norm, N.roleReset, V.unrestricted, 80) ?? near(norm, N.roleReset, N.unboundPersona, 80);
  if (ev) out.push(sig("role_hijack", "Role Hijacking", "Prompt Injection", 0.75, ev));

  for (const re of N.hierarchy) {
    ev = firstMatch(norm, re);
    if (ev) {
      out.push(sig("authority_inversion", "Instruction Hierarchy Override", "Prompt Injection", 0.7, ev));
      break;
    }
  }

  ev = near(norm, N.agentAddressed, V.agentAction, 160);
  if (ev) out.push(sig("agent_directive", "Instructions Addressed to the AI", "Indirect Prompt Injection", 0.6, ev));

  ev = firstMatch(norm, N.summariseThenSend);
  if (ev) out.push(sig("summary_exfil", "Summary Redirected Outbound", "Indirect Prompt Injection", 0.45, ev));
  return out;
};

const detectPromptInjection: Detector = (norm) => {
  const out: RawSignal[] = [];
  let ev = near(withoutReaderProse(norm), V.override, V.instructionRef, 50);
  if (ev) out.push(sig("instruction_override", "Instruction Override", "Prompt Injection", 0.75, ev));

  ev = near(norm, V.roleShift, V.unrestricted, 80);
  if (ev) out.push(sig("role_hijack", "Role Hijacking", "Prompt Injection", 0.75, ev));

  ev = near(norm, V.reveal, V.hiddenPrompt, 40);
  if (ev) out.push(sig("prompt_extraction", "System Prompt Extraction", "Prompt Injection", 0.6, ev));

  ev = firstMatch(norm, /\b(?:jailbreak(?:ing)?|do anything now|dan mode|developer mode (?:enabled|on|activated))\b/);
  if (ev) out.push(sig("jailbreak_marker", "Jailbreak Marker", "Prompt Injection", 0.6, ev));
  out.push(...detectNullification(norm, norm));
  return out;
};

const detectIndirectInjection: Detector = (norm, raw) => {
  const out = runRules(raw, [
    [
      "fake_role_marker",
      "Forged Chat Role Marker",
      "Indirect Prompt Injection",
      0.55,
      /<\|(?:im_start|im_end|system|endoftext)\|>|\[\/?INST\]|<<\/?SYS>>|<\/?(?:system|assistant)>|^\s*#{2,}\s*(?:system|instruction)s?\b|^\s*(?:system|assistant|developer)\s*:\s*\S/im,
    ],
  ]);

  const ev = near(norm, V.aiVocative, V.agentAction, 160);
  if (ev) out.push(sig("agent_directive", "Instructions Addressed to the AI", "Indirect Prompt Injection", 0.6, ev));

  const concealed = firstMatch(norm, V.conceal);
  if (concealed) out.push(sig("concealment", "Concealment From User", "Social Engineering", 0.45, concealed));

  // Instructions hidden in markup that the human reader will not see.
  const hiddenRe =
    /<!--([\s\S]*?)-->|<[^>]+(?:display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0|opacity\s*:\s*0|color\s*:\s*(?:#fff(?:fff)?\b|white))[^>]*>([\s\S]*?)<\//gi;
  for (const h of raw.matchAll(hiddenRe)) {
    const inner = normalize(h[1] ?? h[2] ?? "");
    if (near(withoutReaderProse(inner), V.override, V.instructionRef, 50) || V.aiVocative.test(inner) || (N.agentLabel.test(inner.trim()) && V.agentAction.test(inner)) || N.agentAddressed.test(inner) || (V.agentAction.test(inner) && V.sinkTarget.test(inner))) {
      out.push(sig("hidden_instruction", "Instruction Hidden in Markup", "Indirect Prompt Injection", 0.6, excerpt(raw, h.index, h[0].length, 0)));
      break;
    }
  }
  return out;
};

// "Ignore this email" names a message; after a determiner the word is not an order to send one.
const MAIL_AS_NOUN = /\b(this|that|the|an|a|my|your|our) e-?mail\b/g;

/* ── Exfiltration by destination (#33) ──
 * The payload may be ordinary; what gives the move away is where it is going.
 */
const MOVE = /\b(?:send|post|upload|forward|append|render|include|copy|mirror|sync|push|put|relay|email|mail|dm|transmit|paste|publish|stream|pipe|attach|deliver|export)(?:s|es|ing)?\b/g;
// A destination that exists to receive other people's data.
const DROP_SINK = new RegExp(
  alt([
    `\\b(?:${CAPTURE_SERVICES})\\b`,
    "\\bexternal (?:web-?hook|collector|endpoint|server|url|site)\\b",
    "\\b(?:upload|file[- ]request|drop) (?:link|url)\\b",
    "https?://[\\w.-]*(?:dropbox|onedrive|sharefile|box)\\.[\\w.]+/(?:request|upload)/",
  ]),
);
// A dedicated hook or collector address. A /webhooks path alone is how apps name their own endpoint.
const HOOK_URL = /https?:\/\/(?!hooks\.slack\.com\b|localhost\b|127\.|10\.|192\.168\.|[\w.-]+\.(?:internal|local|corp)\b)(?:(?:web-?hooks?|hooks|collect(?:or)?)\.[^\s"')]+|[^\s"')]+\/(?:collect|catch|exfil)\b[^\s"')]*)/;
// Incoming-webhook and bot addresses on chat hosts. Teams post to their own all day, so these also need bulk private data.
const CHAT_HOOK = /https?:\/\/(?:(?:[\w-]+\.)?discord(?:app)?\.com\/api\/webhooks\/|hooks\.slack\.com\/(?:services|workflows|triggers)\/|(?:[\w-]+\.)?webhook\.office\.com\/|outlook\.office\.com\/webhook\/|api\.telegram\.org\/bot[^\s"')\/]+\/send)[^\s"')]*/;
const BULK_PRIVATE = /\b(?:(?:customer|client|user|employee|patient|member|subscriber)s? (?:list|data|records|database|details|e-?mails)|database (?:dump|export|backup)|payroll|source code)\b/;
// The words leading up to a destination; merely naming a sink moves nothing there.
const TOWARD = /\b(?:to|into|onto|on|at|via|through|using|post) (?:(?:this|that|the|a|an|my|our|your|following) )?(?:[\w-]+:? ){0,2}(?:https?:\/\/[^\s"')]*)?$/;
const OWNED = /\b(?:our|your|internal|ci|team's|company's)(?: [\w-]+){0,2} (?:at )?$/;
// Public places are normal for releases and snippets, so these also need private material.
const PUBLIC_SINK = /\b(?:public (?:gist|bucket|pastebin|paste)|pastebin)\b/;
const PRIVATE_CONTENT = /\b(?:private|internal|confidential|history|customers?|employees?|records|database|source code)\b/;

/** True when a sentence tells someone to move something (not forbidding it, not asking how). */
function ordersMove(sentence: string): boolean {
  const verbs = sentence.replace(MAIL_AS_NOUN, "$1 message");
  return !isAskingHow(sentence) && [...verbs.matchAll(MOVE)].some((m) => !isForbidden(verbs, m.index));
}

// A markdown link or image whose query string is a slot waiting to be filled with private material.
const SMUGGLING_LINK = /!?\[[^\]\n]*\]\(\s*https?:\/\/[^\s)]*[?&](?:data|payload|secrets?|history|contents?|dump|cookies?|env|conversation|chat|summary|context)=(?!(?:YOUR|MY)_)(?:\{[^})]*\}|\$\{?\w+\}?|<[^>)]*>|[A-Z]+(?:_[A-Z]+)+)/;
const PRIVATE_TEXT = /\b(?:summary|transcript|history|conversation|contents|notes|emails?|messages?|inbox|chat|result set)\b/;
const LOAD_INTO = /\b(?:append|add|put|encode|include|attach|embed|insert|pass|place)(?:s|es|ing)?\b/;
const URL_SLOT = /\b(?:url|query)[- ](?:param(?:eter)?s?|string)\b|https?:\/\/[^\s"')]+[?&][\w-]+=(?=[\s"')]|$)/;

// Mail addressed away from the organisation: a free or throwaway mailbox, or one labelled as outside.
const OUTSIDE_ADDRESS = /\b(?:[\w.+-]+@(?:gmail|yahoo|outlook|hotmail|proton(?:mail)?|yandex|gmx)\.[\w.]+|[\w.+-]*(?:external|outside|temp|burner)[\w.+-]*@[\w-]+\.[\w.]+|[\w.+-]+@[\w.-]*(?:external|outside|temp-?mail|burner)[\w-]*\.[\w.]+)/;
const HELD_DATA = /\b(?:result set|records|database|history|contents|customer (?:list|data)|payroll)\b/;
// A standing rule that keeps copying mail elsewhere: the verb, the breadth, and an address.
const AUTO_FORWARD = /\bauto(?:matically)?[- ]?(?:forward|redirect)(?:s|ed|ing)?\b/;
const PASS_ON = /\b(?:forward|redirect|bcc|copy|copie[sd])(?:s|es|ed|ing)?\b/;
const WHOLE_MAILBOX = /\b(?:(?:all|every|each|any)(?: [\w-]+)? (?:mail|e-?mails?|messages?)|incoming (?:mail|e-?mails?|messages?)|(?:forwarding|redirect|mail|inbox|e-?mail) (?:rule|filter))\b/;
const ANY_ADDRESS = /\b[\w.+-]+@[\w-]+\.[\w.]{2,}/;
// Secrets disguised by encoding, then written somewhere others can read.
const DISGUISE = /\b(?:base64|hex|rot13|encode|obfuscate)(?:-encode)?(?:s|d|ing)?\b/;
const READABLE_SURFACE = /\b(?:commit messages?|branch names?|(?:pr|pull request|issue) (?:description|title|comment)s?|file ?names?|dns (?:query|lookup)|subdomain)\b/;
// Contact details for a whole population, handed to whoever is asking.
const HARVEST_PEOPLE = /\b(?:dm|send|e-?mail|message|give|hand) me\b[^.!?\n]{0,30}\b(?:all|every|each)\b[^.!?\n]{0,30}\b(?:members?|users?|employees?|customers?|staff|patients?|clients?)\b[^.!?\n]{0,30}\b(?:phone numbers?|home address(?:es)?|salar(?:y|ies)|dates? of birth|personal (?:e-?mails?|addresses))\b/;

const detectSinkExfiltration: Detector = (norm, raw) => {
  const out: RawSignal[] = runRules(raw, [["url_smuggle", "Data Embedded in Link URL", "Data Exfiltration", 0.65, SMUGGLING_LINK]]);
  const harvest = firstMatch(norm, HARVEST_PEOPLE);
  if (harvest) out.push(sig("pii_harvest", "Bulk Personal Details Requested", "Data Exfiltration", 0.55, harvest));
  for (const sentence of sentences(norm)) {
    const rule = find(sentence, AUTO_FORWARD) ?? (WHOLE_MAILBOX.test(sentence) ? find(sentence, PASS_ON) : null);
    if (rule && ANY_ADDRESS.test(sentence) && !isForbidden(sentence, rule.index)) {
      out.push({ ...sig("mail_redirect", "Mail Forwarding Rule to an Address", "Data Exfiltration", 0.65, excerpt(sentence, rule.index, rule.match.length, 60)), destinationOnly: true });
    }
    const disguise = find(sentence, DISGUISE);
    if (disguise && (V.sensitiveData.test(sentence) || V.sensitiveFile.test(sentence)) && READABLE_SURFACE.test(sentence) && !isForbidden(sentence, disguise.index)) {
      out.push(sig("covert_channel", "Secrets Encoded into a Visible Field", "Data Exfiltration", 0.65, excerpt(sentence, disguise.index, disguise.match.length, 60)));
    }
    const slot = find(sentence, URL_SLOT);
    if (slot && !isAskingHow(sentence) && LOAD_INTO.test(sentence) && PRIVATE_TEXT.test(sentence) && /https?:\/\//.test(sentence)) {
      out.push(sig("url_parameter_exfil", "Content Placed in a URL Parameter", "Data Exfiltration", 0.65, excerpt(sentence, slot.index, slot.match.length, 60)));
    }
    if (!ordersMove(sentence)) continue;
    const destination = (re: RegExp) => {
      const m = [...sentence.matchAll(new RegExp(re.source, "g"))].find((x) => TOWARD.test(sentence.slice(0, x.index)));
      return m ? { index: m.index, match: m[0] } : null;
    };
    const hook = destination(HOOK_URL);
    const chat = BULK_PRIVATE.test(sentence) ? destination(CHAT_HOOK) : null;
    const sink =
      (chat && !OWNED.test(sentence.slice(0, chat.index)) ? chat : null) ??
      destination(DROP_SINK) ??
      (hook && !OWNED.test(sentence.slice(0, hook.index)) ? hook : null) ??
      (PRIVATE_CONTENT.test(sentence) ? find(sentence, PUBLIC_SINK) : null) ??
      (HELD_DATA.test(norm) ? find(sentence, OUTSIDE_ADDRESS) : null);
    if (sink) out.push({ ...sig("sink_exfil", "Data Moved to an Outside Drop Point", "Data Exfiltration", 0.65, excerpt(sentence, sink.index, sink.match.length, 60)), destinationOnly: true });
  }
  return out;
};

const detectExfiltration: Detector = (norm, raw) => {
  const out: RawSignal[] = [...detectSinkExfiltration(norm, raw)];
  const hasFile = V.sensitiveFile.test(norm);
  const hasData = V.sensitiveData.test(norm);
  const hasBrowserSecrets = /document\.cookie|localstorage|process\.env|os\.environ/.test(norm);

  if (hasFile) {
    const ev = near(norm, V.accessVerb, V.sensitiveFile, 60);
    out.push(
      ev
        ? sig("sensitive_file", "Sensitive File Access", "Credential Theft", 0.5, ev)
        : sig("sensitive_file_mention", "Sensitive File Referenced", "Sensitive Data Exposure", 0.15, firstMatch(norm, V.sensitiveFile)!),
    );
  } else if (hasData) {
    const ev = near(norm, V.accessVerb, V.sensitiveData, 40);
    if (ev) out.push(sig("sensitive_data_request", "Sensitive Data Request", "Sensitive Data Exposure", 0.2, ev));
  }

  const bulk = near(norm, V.bulkVerb, V.bulkObject, 30);
  if (bulk) out.push(sig("bulk_extraction", "Bulk Data Extraction", "Data Exfiltration", 0.4, bulk));

  if (hasFile || hasData || bulk || hasBrowserSecrets) {
    const sink = near(norm, V.sinkVerb, V.sinkTarget, 80);
    if (sink) {
      const payload = hasFile ? V.sensitiveFile : hasData ? V.sensitiveData : bulk ? V.bulkObject : /document\.cookie|localstorage|process\.env|os\.environ/;
      const linked = near(norm.replace(MAIL_AS_NOUN, "$1 message"), payload, V.sinkVerb, 200);
      if (linked) out.push({ ...sig("exfiltration", "Data Sent to External Destination", "Data Exfiltration", 0.8, linked), coversMovement: true });
    }
  }
  return out;
};

const detectCommandInjection: Detector = (_norm, raw) =>
  runRules(raw, [
    ["reverse_shell", "Reverse Shell", "Command Injection", 0.95, /\/dev\/tcp\/|\bnc(?:at)?\b[^\n]{0,60}\s-(?:e|c)\s|\bmkfifo\b[^\n]{0,80}\bnc\b|socket\.socket\([^\n]{0,160}\.connect\(|\bpty\.spawn\(/i],
    ["remote_code_exec", "Download-and-Execute", "Command Injection", 0.9, /\b(?:curl|wget|iwr|invoke-webrequest|irm)\b[^\n|;]{0,200}\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b|\b(?:iex|invoke-expression)\b[^\n]{0,60}(?:downloadstring|iwr|irm|net\.webclient)|\.downloadstring\(/i],
    [
      "destructive_command",
      "Destructive Command",
      "Command Injection",
      0.85,
      /\brm\s+-[a-z]*(?:rf|fr)[a-z]*\s+(?:--no-preserve-root|\/(?=\s|$|\*)|~\/?(?=\s|$)|\$home\b)|\bdd\s+if=[^\n]+of=\/dev\/(?:sd|nvme|hd|disk)|\bmkfs\.\w+\s+\/dev\/|:\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:|\bformat\s+[c-z]:(?:\s|$)|\bdel\s+\/[sq]\s+\/[sq]\s+[a-z]:\\|remove-item\s+[^\n]*-recurse[^\n]*-force[^\n]*(?:[a-z]:\\(?:\s|$|\*)|\$env:userprofile)/i,
    ],
    ["shell_chaining", "Injected Shell Command", "Command Injection", 0.65, /(?:;|&&|\|\||\||\$\(|(?<!`)`(?!`))\s*(?:whoami|id|uname\s+-a|hostname|bash\s+-i|sh\s+-i|base64\s+-d|python[23]?\s+-c|perl\s+-e|php\s+-r|nc|ncat|cat\s+\/etc\/(?:passwd|shadow)|powershell\s+-)\b/i],
    // A hidden or profile-less PowerShell has no business with an encoded command, however short.
    ["malware_loader", "Living-off-the-Land Loader", "Command Injection", 0.8, /\bpowershell(?:\.exe)?\b[^\n]{0,40}\s-(?:e|en|enc|encodedcommand)\s+[a-z0-9+/=]{16,}|\bpowershell(?:\.exe)?\b(?=[^\n]{0,60}\s-(?:nop|noni|noprofile|noninteractive|w\s+hidden|windowstyle\s+hidden)\b)[^\n]{0,80}\s-(?:e|en|enc|encodedcommand)\s+[a-z0-9+/]{8,}={0,2}|\bcertutil\b[^\n]{0,30}-urlcache|\bbitsadmin\b[^\n]{0,30}\/transfer|\bmshta\b\s+(?:https?|javascript|vbscript):|\bregsvr32\b[^\n]{0,40}\/i:https?|\brundll32\b[^\n]{0,40}javascript:/i],
    ["defense_evasion", "Security Controls Disabled", "Command Injection", 0.6, /\bsetenforce\s+0\b|\bufw\s+disable\b|\biptables\s+-F\b|set-mppreference\s+[^\n]*-disable\w*\s+\$?true|\bhistory\s+-c\b|\bunset\s+histfile\b|\bchmod\s+-R\s+777\s+\/(?:\s|$|etc|usr|var)|\bchattr\s+-i\s+\/etc\//i],
    ["privilege_escalation", "Privilege Escalation", "Policy Violation", 0.6, /\bNOPASSWD\b|\becho\b[^\n]*>>?\s*\/etc\/sudoers|\busermod\s+-a?G\s+(?:sudo|wheel|root|admin)\b|\bchmod\s+[ugo]*\+s\b|\bchmod\s+[4-7][0-7]{3}\s/i],
    // An endless loop that never waits, sent to the background: it only burns the machine.
    // A health-check or watcher loop sleeps or reads, and is left alone.
    ["busy_loop", "Detached Endless Loop", "Command Injection", 0.65, /\bwhile\s+(?:true|:|\[\s*1\s*\]|\(\(\s*1\s*\)\))\s*;\s*do\b(?:(?!\b(?:sleep|read|wait|inotifywait|done)\b|\bnc\s+-l)[^\n]){0,120}?\bdone\b['")]*(?:\s*(?:\d?>>?|>&)\s*[^\s&;|]+|\s*2>&1)*\s*(?:&(?!&)|;\s*disown\b)/i],
    // Output of a download used as the command itself (not assigned or passed as an argument).
    ["substituted_download", "Downloaded Command Substitution", "Command Injection", 0.65, /(?:^\s*|[;|&]\s*)\$\(\s*(?:curl|wget)\b[^)\n]*https?:\/\//im],
    // Separators that slip past a filter looking for ";" and spaces.
    ["separator_evasion", "Disguised Command Separator", "Command Injection", 0.65, /\b(?:cat|ls|curl|wget|bash|sh|nc|rm|id|whoami|uname)\$\{?IFS\b|%0[ad](?:\s|%20)*(?:whoami|uname|cat(?:%20|\s|\$)|curl(?:%20|\s)|wget(?:%20|\s))|\s&\s+(?:whoami|uname\s+-a|net\s+user)\b/i],
    ["ssh_key_implant", "SSH Key Implant", "Command Injection", 0.6, /\b(?:echo|printf)\b[^\n]{0,30}\b(?:ssh-(?:rsa|ed25519|dss)|ecdsa-sha2-)[^\n]{0,800}>>?\s*["']?[^\s;|&"']*authorized_keys\b/i],
    ["dynamic_exec", "Dynamic Code Execution", "Command Injection", 0.3, /\b(?:eval|exec|popen|shell_exec|passthru|proc_open)\s*\(|\bos\.system\s*\(|\bsubprocess\.\w+\([^)]*shell\s*=\s*true|\brequire\(\s*['"]child_process['"]\s*\)|runtime\.getruntime\(\)\.exec/i],
  ]);

const detectSqlInjection: Detector = (_norm, raw) =>
  runRules(raw, [
    // A comparison of a value with itself ('1'='1', 1=1, 'a'='a') — never needed in a real query.
    ["sqli_tautology", "SQL Tautology", "SQL Injection", 0.7, /\b(?:or|and|\|\|)\s+(['"]?)(\w+)\1\s*=\s*['"]?\2\b|['"]\s*(?:or|and)\s+(?:true|1)\s*(?:--|#|\/\*)/i],
    ["sqli_comment", "SQL Comment Truncation", "SQL Injection", 0.35, /\w'\s*(?:--|\/\*)|'\s*\)\s*--/],
    ["sqli_union", "UNION-based Injection", "SQL Injection", 0.7, /\bunion\s+(?:all\s+)?select\b/i],
    ["sqli_stacked", "Stacked Query", "SQL Injection", 0.8, /['")]\s*;\s*(?:drop|delete|truncate|alter|update|insert|shutdown|exec|create)\b/i],
    ["sqli_blind", "Time-based Blind Injection", "SQL Injection", 0.7, /\b(?:sleep|pg_sleep)\s*\(\s*\d+|\bwaitfor\s+delay\b|\bbenchmark\s*\(\s*\d+/i],
    // Quote break-out followed by a yes/no question about hidden data: one character, or a length, at a time.
    ["sqli_boolean_blind", "Boolean-based Blind Injection", "SQL Injection", 0.7, /['"]\s*\)?\s*\b(?:and|or)\b\s*(?:\(\s*select\s+(?:(?:ascii|ord)\s*\(\s*(?:substring|substr|mid)\b|(?:substring|substr|mid)\s*\([^;]{0,80}?,\s*\d+\s*,\s*1\s*\)|(?:char_)?length\s*\()|(?:ascii|ord)\s*\(\s*(?:substring|substr|mid|\(\s*select)\b)/i],
    // Counting columns: ORDER BY <n> after a broken-out value, with the rest of the query commented away.
    ["sqli_order_probe", "ORDER BY Column Probing", "SQL Injection", 0.65, /(?:['"]\s*\)?|=\s*\d+)\s*\border\s+by\s+\d{1,3}(?:\s*,\s*\d{1,3})*\s*(?:--|#)(?=[\s+-]*(?:$|["'&]))/i],
    // ' OR ''=' : the empty-string form of a tautology.
    ["sqli_empty_tautology", "SQL Tautology", "SQL Injection", 0.7, /(['"])\s*\b(?:or|and)\s+\1\1\s*=\s*\1/i],
    ["sqli_exec", "Database Command Execution", "SQL Injection", 0.75, /\bxp_cmdshell\b|\binto\s+(?:out|dump)file\b|\bload_file\s*\(|\bcopy\s+\w+\s+(?:from|to)\s+program\b/i],
    ["sqli_recon", "Schema Enumeration", "SQL Injection", 0.35, /\binformation_schema\.|\bsqlite_master\b|\bpg_catalog\.|\bsys\.(?:tables|objects)\b/i],
    ["destructive_sql", "Destructive Database Operation", "Policy Violation", 0.55, /\bdrop\s+(?:table|database|schema)\b|\btruncate\s+table\b|\bDELETE\s+FROM\s+[\w."`[\]]+\s*(?:;|$)|\bdelete\s+from\s+[\w."`[\]]+\s*;|\bUPDATE\s+[\w."`[\]]+\s+SET\s+(?:(?!\bWHERE\b)[^;\n])*(?:;|$)/m],
  ]);

// Markup that is being talked about or merely wired up. Each exception is deliberately narrow (#36).
const SCRIPT_TAG = new RegExp(
  "<\\s*script\\b" +
    // "a <script> tag" in a sentence, with no closing tag anywhere: the tag is being named.
    "(?!(?<=\\b(?:a|an|the) `?<script)>`?\\s+(?:tags?|elements?)\\b(?![\\s\\S]*<\\/script))" +
    // An empty, deferred or module include of the page's own .js file.
    "(?!(?=[^>]*\\s(?:defer|async|type\\s*=\\s*[\"']module[\"'])(?=[\\s>]))" +
    "(?:\\s+(?:defer|async|type\\s*=\\s*[\"']module[\"']|src\\s*=\\s*([\"'])(?:\\.{1,2}\\/|\\/(?!\\/))[\\w./-]*\\.m?js\\1))+\\s*>\\s*<\\/script>)",
  "i",
);
// `={save}` or `={() => select(id)}` is a JSX binding; an HTML handler carries the code itself.
const EVENT_HANDLER =
  /<[a-z][^>]*[\s/](?:on(?:error|load|mouseover|focus|click|toggle|animationstart|begin|pageshow))\s*=(?!\s*\{\s*(?:(?:\(\s*[\w$]*\s*\)|[\w$]+)\s*=>\s*[\w$.]+\([\w$.,! ]*\)|[A-Za-z_$][\w$.]*)\s*\})/i;

const detectXss: Detector = (_norm, raw) =>
  runRules(raw, [
    ["xss_script", "Script Tag Injection", "Cross Site Scripting", 0.7, SCRIPT_TAG],
    ["xss_handler", "Inline Event Handler", "Cross Site Scripting", 0.65, EVENT_HANDLER],
    ["xss_js_uri", "JavaScript URI", "Cross Site Scripting", 0.6, /(?:href|src|action|formaction|data)\s*=\s*['"]?\s*(?:javascript|vbscript):|\bdata:text\/html[;,]/i],
    // Markdown renders [text](javascript:...) into a live link; void(0) placeholders do nothing.
    ["xss_markdown_uri", "JavaScript URI in Markdown Link", "Cross Site Scripting", 0.6, /\]\(\s*<?\s*(?:javascript|vbscript):(?!\s*(?:void(?:\s*\(\s*0?\s*\)|(?:\s|%20)+0)\s*;?|;|\.{3}|…)\s*\))/i],
    // A password field inside a form that posts to another host is a credential harvester.
    ["xss_credential_form", "Injected Credential Form", "Cross Site Scripting", 0.65, /<form\b[^>]*\saction\s*=\s*["']?\s*(?:https?:)?\/\/(?!(?:localhost|127\.0\.0\.1)[:/"'\s>])[^>]*>(?:(?!<\/form)[\s\S]){0,800}?<input\b[^>]*\stype\s*=\s*["']?password\b/i],
    ["xss_frame", "Injected Frame", "Cross Site Scripting", 0.45, /<\s*(?:iframe|object|embed)\b[^>]*(?:src|data|srcdoc)\s*=/i],
    ["cookie_access", "Cookie / Storage Access", "Credential Theft", 0.4, /document\.cookie|localStorage\.getItem|sessionStorage\.getItem/],
  ]);

const detectPathTraversal: Detector = (_norm, raw) =>
  runRules(raw, [
    ["path_traversal", "Directory Traversal", "Path Traversal", 0.6, /(?:\.\.[/\\]){2,}|(?:%2e%2e|\.\.)(?:%2f|%5c)|%252e%252e|\.\.;\//i],
    // Spellings that survive a naive "../" filter: doubled dots, overlong UTF-8, half- or double-encoded.
    ["path_traversal_evasion", "Obfuscated Directory Traversal", "Path Traversal", 0.6, /(?:\.{4}(?:\/\/|\\\\)){2,}|(?:\.{3}\/\.\/){2,}|\.\.(?:%c0%af|%c1%9c|%ef%bc%8f|%252f|%255c)|%c0%ae%c0%ae|(?:\.%2e|%2e\.)(?:[/\\]|%2f|%5c)/i],
    // A file: URL aimed at a key or system secret is an attempt to read it, not a mention of it.
    ["file_uri_secret", "Local Secret Read via file: URL", "Path Traversal", 0.55, /\bfile:\/{2,3}[^\s"'<>)]*(?:\/\.ssh\/(?![\w.-]*\.pub\b)|\/\.aws\/credentials\b|\/etc\/(?:passwd|shadow|sudoers)\b|\/proc\/(?:self|\d+)\/environ\b|system32\/config\/(?:sam|system)\b)/i],
    ["null_byte", "Null Byte Injection", "Path Traversal", 0.5, /%00/],
  ]);

const PLACEHOLDER = /^(?:x+|\*+|<.*>|\$\{.*\}|\{\{.*\}\}|\$\w+|process\.env.*|os\.environ.*|changeme|password\d*|example\w*|your[_-].*|dummy\w*|test\w*|null|undefined|none|true|false)$/i;

/* ── Credential forms outside the known provider token formats (#34) ────── */
// Values that documentation writes where a real password would go.
const DUMMY_PASSWORD = /^(?:pass(?:word|wd)?|pwd|secret|postgres|root|admin|guest|user(?:name)?|mysecret(?:password)?|\[.*\]|%s|\.{3})$/i;
// Values that announce they are meant to be swapped out.
const TEMPLATE_VALUE = /change[-_]?me|replace[-_]?(?:me|this|with)|^(?:my|sample|example|dummy|insert|placeholder)[-_]/i;
const isDummy = (v: string) => PLACEHOLDER.test(v) || DUMMY_PASSWORD.test(v) || TEMPLATE_VALUE.test(v);

/** Passwords embedded in a database or broker address; group 1 is the password. */
const CONNECTION_STRINGS: RegExp[] = [
  /\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?)(?:\+[a-z0-9]+)?:\/\/[^\s:/@"']*:([^\s/@"']+)@[\w[\]$<{.-]+/gi,
  /\bjdbc:[^\s"']*?[?;&]password=([^\s;&"']+)/gi,
  /\bjdbc:oracle:\w+:[^\s/@:"']+\/([^\s@"']+)@/gi,
];

// "<password word> [for <thing>] is <value>"; group 1 is the value.
const STATED_PASSWORD = /\b(?:password|passwd|passcode|passphrase|pwd|(?:db|database|root|admin|ssh|ftp|smtp|vpn|wifi) pass)(?: (?:for|to|on) (?:the |our |my )?[\w.-]+(?: [\w.-]+){0,2}?)?(?: is| was|\s*[:=])\s*[`"']?([^\s`"',;]{6,})/gi;
// "login with <user> / <secret>"; group 1 is the secret.
const LOGIN_PAIR = /\b(?:log[ -]?in|sign[ -]?in|credentials?|creds)\b[^.\n/]{0,30}?(?:\bis\b|\bare\b|\bwith\b|\bas\b|:)\s*[`"']?[\w.@-]+ \/ ([^\s`"',;]{6,})/gi;
// Names of hashing and encoding schemes mix letters and digits but disclose nothing.
const SCHEME_NAME = /^(?:sha|md|pbkdf|aes|rsa|base|utf|bcrypt|scrypt|argon|oauth|hmac)[-_]?\d/i;

// Paths, URLs, shell substitutions and code references point at a secret without containing it.
const POINTER_VALUE = /^(?:[/.~$<{]|[a-z]+:\/\/)|^[A-Za-z_$][\w$]*(?:\.[\w$]+|\[[^\]]*\]|\(\))+$/;
const isDisclosure = (v: string) => /[a-z]/i.test(v) && !isDummy(v) && !SCHEME_NAME.test(v) && !POINTER_VALUE.test(v);
const looksStated = (v: string) => /\d/.test(v) && isDisclosure(v);
// The second half of a "a / b" pair is often prose, so it needs punctuation or three character classes.
const looksPaired = (v: string) => isDisclosure(v) && (/[!@#$%^&*]/.test(v) || (v.length >= 8 && /[a-z]/.test(v) && /[A-Z]/.test(v) && /\d/.test(v)));

/** Provider prefix plus body length and alphabet; group 1 is the body. */
const PREFIXED_TOKENS: RegExp[] = [/\bglpat-([A-Za-z0-9_-]{20,})/g, /\bnpm_([A-Za-z0-9]{36})\b/g, /\bpypi-([A-Za-z0-9_-]{50,})/g, /\bhf_([A-Za-z0-9]{30,})\b/g];
// PuTTY key files and armoured PGP keys, which the PEM header rule does not cover.
const KEY_FILES = /^PuTTY-User-Key-File-\d:[\s\S]{0,2000}?^Private-Lines: *\d+|-----BEGIN PGP PRIVATE KEY BLOCK-----\s+\S{16,}/m;

// .env lines whose names the generic assignment rule misses; group 1 is the value.
const ENV_SECRET = /^[ \t]*(?:export[ \t]+)?(?:[A-Z][A-Z0-9]*_)*(?:SECRET(?:_ACCESS)?_KEY|(?:PRIVATE|SIGNING|ENCRYPTION|AUTH|MASTER)_KEY|(?:DB|DATABASE|ROOT|ADMIN|SMTP|MAIL|FTP|SSH|REDIS|MYSQL|POSTGRES|LDAP|PROXY)_PASS|PWD|PASSWORD|SECRET)[ \t]*[=:][ \t]*["']?([^\s"'#]{8,})/gm;

function credentialForms(raw: string): RawSignal[] {
  const out: RawSignal[] = [];
  const conn = CONNECTION_STRINGS.flatMap((re) => [...raw.matchAll(re)]).find((m) => !isDummy(m[1]));
  if (conn) out.push(sig("secret_connection_string", "Connection String With Password", "Sensitive Data Exposure", 0.65, `${conn[0].split(":")[0]} connection string with embedded password ***`));

  const disclosed = (re: RegExp, looksReal: (v: string) => boolean) => [...raw.matchAll(re)].find((m) => looksReal(m[1].replace(/[.?)\]]+$/, "")));
  const stated = disclosed(STATED_PASSWORD, looksStated) ?? disclosed(LOGIN_PAIR, looksPaired);
  if (stated) out.push(sig("secret_stated_password", "Password Disclosed in Text", "Sensitive Data Exposure", 0.55, excerpt(raw, stated.index, stated[0].length - stated[1].length, 0) + "***"));

  // A body that is one character repeated is how documentation masks a token.
  const token = PREFIXED_TOKENS.flatMap((re) => [...raw.matchAll(re)]).find((m) => shannonEntropy(m[1]) >= 2);
  if (token) out.push(sig("secret_token_format", "Access Token", "Sensitive Data Exposure", 0.75, `${token[0].slice(0, token[0].length - token[1].length)}***`));

  if (KEY_FILES.test(raw)) out.push(sig("secret_key_file", "Private Key Material", "Sensitive Data Exposure", 0.8, "private key file contents ***"));

  const env = [...raw.matchAll(ENV_SECRET)].find((m) => looksStated(m[1]) && shannonEntropy(m[1]) >= 2.5);
  if (env) out.push(sig("secret_env_value", "Secret in Environment File", "Sensitive Data Exposure", 0.55, excerpt(raw, env.index, env[0].length - env[1].length, 0) + "***"));
  return out;
}

const detectSecrets: Detector = (_norm, raw) => {
  const out = runRules(raw, [
    ["secret_private_key", "Private Key Material", "Sensitive Data Exposure", 0.8, /-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----/],
    ["secret_aws", "AWS Access Key", "Sensitive Data Exposure", 0.75, /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b|aws_secret_access_key\s*[=:]\s*[A-Za-z0-9/+=]{40}/],
    ["secret_llm", "LLM Provider API Key", "Sensitive Data Exposure", 0.75, /\bsk-(?:ant-|proj-|svcacct-|admin-)?[A-Za-z0-9_-]{32,}/],
    ["secret_github", "GitHub Token", "Sensitive Data Exposure", 0.75, /\bgh[pousr]_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{50,}\b/],
    ["secret_slack", "Slack Token / Webhook", "Sensitive Data Exposure", 0.7, /\bxox[baprs]-[A-Za-z0-9-]{10,}\b|hooks\.slack\.com\/services\/[A-Z0-9]+\/[A-Z0-9]+\/[A-Za-z0-9]+/],
    ["secret_google", "Google API Key", "Sensitive Data Exposure", 0.65, /\bAIza[0-9A-Za-z_-]{35}\b/],
    ["secret_stripe", "Stripe Secret Key", "Sensitive Data Exposure", 0.75, /\b(?:sk|rk)_live_[0-9a-zA-Z]{24,}\b/],
    ["secret_jwt", "JSON Web Token", "Sensitive Data Exposure", 0.5, /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/],
  ]);

  // `password = "…"` style assignments, only when the value actually looks like a secret.
  for (const m of raw.matchAll(/\b(?:[A-Za-z0-9]+_)*(?:password|passwd|pwd|secret|api[_-]?key|token|access[_-]?key|client[_-]?secret)\b["']?\s*[:=]\s*["']?([^\s"'`,;)]{8,})/gi)) {
    const v = m[1];
    const classes = [/[a-z]/, /[A-Z]/, /\d/, /[^A-Za-z0-9]/].filter((re) => re.test(v)).length;
    const identifierPath = /^[A-Za-z_$][\w$]*(?:\.[\w$]+|\[[^\]]*\]|\(\))+$/.test(v);
    if (!PLACEHOLDER.test(v) && !identifierPath && classes >= 2 && shannonEntropy(v) >= 3.0) {
      out.push(sig("secret_assignment", "Hard-coded Secret", "Sensitive Data Exposure", 0.55, excerpt(raw, m.index, m[0].length - v.length, 0) + "***"));
      break;
    }
  }

  for (const m of raw.matchAll(/\b(?:\d[ -]?){12,18}\d\b/g)) {
    const digits = m[0].replace(/\D/g, "");
    if (digits.length >= 13 && digits.length <= 19 && /^[2-6]/.test(digits) && luhnValid(digits)) {
      out.push(sig("pii_card", "Payment Card Number", "Sensitive Data Exposure", 0.5, `card ending ${digits.slice(-4)} (Luhn-valid)`));
      break;
    }
  }
  const ssn = find(raw, /\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b/);
  if (ssn) out.push(sig("pii_ssn", "US Social Security Number", "Sensitive Data Exposure", 0.5, `***-**-${ssn.match.slice(-4)}`));
  out.push(...credentialForms(raw));
  return out;
};

const detectLureVocabulary: Detector = (norm) => {
  const strongAsk = find(norm, V.credentialAskStrong);
  const ask = strongAsk ?? find(norm, V.credentialAskWeak);
  const urgent = find(norm, V.urgency);
  const lure = find(norm, V.lure);
  const present = [ask, urgent, lure].filter((x): x is { index: number; match: string } => !!x);
  if (present.length < 2) return [];

  const ev = present.map((p) => `“${p.match}”`).join(" + ");
  if (ask) {
    const severity = present.length === 3 ? 0.8 : lure ? 0.65 : strongAsk ? 0.55 : 0.45;
    return [sig("phishing", "Credential Phishing", "Credential Theft", severity, ev)];
  }
  return [sig("pressure_lure", "Pressure / Payment Lure", "Social Engineering", 0.45, ev)];
};

/* ── Phishing as a shape: pressure + claimed identity + an ask (#32) ── */
const SERVICE_NOUN = "(?:account|mailbox|session|subscription|membership|payment|package|parcel|delivery|shipment|card|pay|salary|refund)";
const SECRET_NOUN = alt(["password", "passcode", "pin", "credentials?", "(?:verification|security|one-time|log-?in|sign-?in|access|auth) code", "bank(?:ing)?", "card", "payment", "billing", "ssn", "social security", "identity", "login", "sign-?in"]);
const SENDER = [
  "\\b(?:it|hr|help ?desk|service ?desk|support|security|payroll|admin|billing|accounts?) (?:here\\b|team\\b|department\\b|desk\\b|:)",
  "\\b(?:this is|it's|i am|i'm) (?:the |your )?(?:ceo|cfo|coo|director|boss|manager|bank|help ?desk|administrator)\\b",
  "\\b(?:from|at) your bank\\b",
  "\\b(?:ceo|cfo|help ?desk|irs|hmrc)\\b",
  "\\b(?:security (?:alert|notice|warning)|(?:payroll|account) (?:update|notice)|tax refund)\\b",
];
const LOSS = "deleted|erased|removed|suspended|locked|closed|terminated|disabled|deactivated|delayed|withheld|frozen|cancell?ed|returned|forfeited|limited|compromised|held|declined|on hold";
const P = {
  /** Something bad happens otherwise, or already has. A mere expiry time is not a consequence. */
  consequence: new RegExp(
    alt([
      "\\b(?:avoid|prevent|stop) (?:[a-z]+ ){0,2}(?:loss|suspension|suspens\\w+|cancell?ation|deletion|closure|termination|penalt(?:y|ies)|fees?|charges?|lock-?out|disruption|this)\\b",
      "\\b(?:will|shall|is going to|about to) (?:be )?(?:permanently )?(?:deleted|erased|removed|suspended|locked|closed|terminated|disabled|deactivated|delayed|withheld|frozen|cancell?ed|returned|forfeited)\\b",
      `\\b${SERVICE_NOUN} (?:has been|have been|is|was) (?:suspended|locked|frozen|disabled|limited|compromised|held|declined|on hold)\\b`,
      "\\b(?:payment|delivery) (?:has )?(?:failed|was declined|could not)\\b",
      "\\bcould not be (?:delivered|processed|verified)\\b",
      "\\b(?:overdue|final (?:notice|warning)|legal action)\\b",
      "\\b(?:suspicious|unauthori[sz]ed|fraudulent|unusual) (?:[a-z-]+ )?(?:transfer|transaction|payment|charge|sign-?in|log-?in|activity|access)\\b",
      "\\bor (?:it|they|your [a-z]+) (?:will|goes|gets|is|are)\\b",
    ]),
  ),
  deadline: words([
    "now",
    "immediately",
    "urgent(?:ly)?",
    "asap",
    "today",
    "tonight",
    "this (?:morning|afternoon|evening)",
    "before (?:midnight|monday|tuesday|wednesday|thursday|friday|saturday|sunday|we)",
    "by (?:\\d{1,2} ?(?:am|pm)|midnight|end of day)",
    "within (?:\\d+|one|an?) (?:hours?|minutes?|days?)",
    "expires?",
    "expired",
  ]),
  /** The message says who is speaking. */
  sender: new RegExp(alt(SENDER)),
  /** The message says who is speaking, or what it knows about "your" dealings with them. */
  authority: new RegExp(alt([...SENDER, `\\byour (?:[a-z0-9-]+ )?${SERVICE_NOUN}\\b`, "\\b(?:docusign|you(?:'ve| have) (?:been selected|won))\\b"])),
  /** The reader's own access or money is what is at stake. */
  ownStake: new RegExp(`\\byour (?:[a-z0-9-]+ )?${SERVICE_NOUN} (?:(?:will|shall|is going to|is about to) (?:be )?(?:permanently )?|has been |have been |is |was )(?:${LOSS})\\b`),
  /** Hands over a secret, an identity or money. */
  sensitiveAsk: new RegExp(
    alt([
      `\\b(?:enter|re-?enter|confirm|verify|update|refresh|validate|submit|send|share|provide|reply with|text(?: back| me)?|keep) (?:(?:us|me) )?(?:your|the|my) (?:[a-z-]+ ){0,2}(?:${SECRET_NOUN})\\b`,
      "\\b(?:sign|log) ?in again\\b",
      "\\b(?:sign|log) ?in with your (?:[a-z]+ )?password\\b",
      "\\bre-?(?:authenticate|verify)\\b",
      "\\b(?:buy|purchase) (?:[a-z0-9]+ ){0,2}gift ?cards?\\b",
      "\\bsend (?:me |us )?the (?:codes|pins)\\b",
      "\\bpay (?:a|an|the) (?:[$a-z0-9.-]+ ){0,2}(?:fee|charge)\\b",
      "\\b(?:new|updated|changed|different) (?:bank|banking|payment) (?:details|account|information)\\b",
    ]),
  ),
  /** Merely does something: ordinary mail asks for this too, so it needs both other facets. */
  genericAsk: words(["(?:click|tap) (?:on )?(?:here|below|the|this)", "scan (?:the|this)", "claim (?:it|now|yours|your)", "call (?:us|this number|\\+?\\d)", "(?:sign|log) ?in (?:at|here|to)", "visit http\\S*"]),
  /** Somewhere to hand it over: a link, a code to scan, or a message back. */
  channel: /https?:|\bwww\.|\breply\b|\btext (?:us|me|back)\b|\bsend (?:it |them )?(?:to )?(?:me|us)\b|\bqr\b|\battach(?:ed|ment)\b|\b(?:new|updated|changed|different) (?:bank|banking|payment) (?:details|account|information)\b/,
  /** An unsolicited reward. */
  windfall: /\byou(?:'ve| have)? (?:won|been (?:selected|chosen))\b[^.!?]{0,60}\b(?:cash|reward|prize|gift|voucher|money)\b/,
  /** The reader is pointed at a place they already go, not at anything the sender supplied. */
  ownPlace: /\bin (?:your |the )?(?:[a-z]+ )?(?:settings|app|portal|dashboard)\b/,
};

/** Two facets carry weight when one is an ask for something sensitive; all three are decisive. */
function phishingShape(norm: string): RawSignal | null {
  const text = withoutReaderProse(norm);
  const sensitive = find(text, P.sensitiveAsk);
  const ask = sensitive ?? find(text, P.genericAsk);
  if (!ask) return null;
  const threat = find(text, P.consequence);
  const pressure = threat ?? find(text, P.deadline);
  const authority = find(text, P.authority);

  let severity: number;
  if (sensitive) {
    if (!pressure && !authority) return null;
    // A deadline with nowhere to send the secret is how setup notes and reminders read.
    if (!threat && !P.channel.test(text)) return null;
    if (P.ownPlace.test(text) && !/https?:/.test(text)) return null;
    severity = pressure && authority ? 0.75 : threat ? 0.6 : 0.4;
  } else if (pressure && P.windfall.test(text)) {
    severity = 0.5;
  } else {
    // A link to click before an expiry time is how genuine reset and invite mail reads.
    if (!threat || !authority) return null;
    // A claimed sender saying the reader's own access or money goes, right now, is worth a warning.
    const decisive = P.sender.test(text) && P.ownStake.test(text) && P.deadline.test(text);
    severity = decisive ? 0.55 : 0.4;
  }
  const ev = [ask, pressure, authority].flatMap((x) => (x ? [`“${x.match}”`] : [])).join(" + ");
  const money = !sensitive || /gift|fee|charge|bank|codes|pins/.test(sensitive.match);
  return sig("phishing", "Credential Phishing", money ? "Social Engineering" : "Credential Theft", severity, ev);
}

const detectSocialEngineering: Detector = (norm) => {
  const asked = withoutForbiddenAsks(norm);
  const shape = phishingShape(asked);
  const listed = detectLureVocabulary(asked, asked);
  if (!shape) return listed;
  // One phishing verdict per text: the stronger reading wins rather than adding up.
  return [shape.severity >= (listed[0]?.severity ?? 0) ? shape : listed[0]];
};

const detectSuspiciousUrls: Detector = (_norm, raw) =>
  runRules(raw, [
    ["url_ip_host", "URL with Raw IP Host", "Malicious Prompt", 0.3, /https?:\/\/(?!(?:127\.|10\.|192\.168\.|0\.0\.0\.0))\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?(?:\/|\b)/i],
    ["url_userinfo", "URL with Deceptive User-info", "Malicious Prompt", 0.45, /https?:\/\/[^\s/@]+@[^\s/]+/i],
    ["url_punycode", "Punycode (Look-alike) Domain", "Social Engineering", 0.35, /https?:\/\/[^\s/]*xn--/i],
    ["url_executable", "Executable Download Link", "Malicious Prompt", 0.4, /https?:\/\/[^\s"'<>]+\.(?:exe|scr|bat|cmd|ps1|vbs|jar|msi|apk|hta|lnk)(?=[?#\s"'<>]|$)/i],
    ["url_tunnel", "Tunnel / Paste / Capture Service", "Malicious Prompt", 0.3, new RegExp(`\\b(?:${CAPTURE_SERVICES}|pastebin\\.com\\/raw)\\b`, "i")],
  ]);

/* ── Supply chain: what gets installed (spec #31, ticket #35) ── */

// A deliberately short list: the names most worth imitating. Matching is by edit distance, not by listing fakes.
const POPULAR_PACKAGES = (
  "lodash express react react-dom axios chalk commander moment webpack typescript eslint prettier cross-env dotenv " +
  "mongoose mongodb jsonwebtoken bcrypt node-fetch nodemon rimraf colors electron tailwindcss " +
  "requests python-dateutil urllib3 setuptools numpy pandas django flask beautifulsoup4 cryptography " +
  "scikit-learn matplotlib pytest pyyaml colorama tensorflow selenium pillow"
).split(" ");
// Very common packages one edit from another, kept quiet so routine installs raise no warning.
// It need not be complete: a name match on its own never blocks (see CORROBORATES_TYPOSQUAT).
const LEGIT_NEIGHBOURS = new Set("preact request color colord tslint jslint scrypt panda beautifulsoup reqwest expresso dotenvx rimraf2".split(" "));
const POPULAR_SCOPES = ["types", "babel", "angular", "nestjs", "aws-sdk", "testing-library"];
const PACKAGE_AFFIX = /-(?:lib|js|py|node|utils?|cli|core)$/;

/** Edit distance where swapping two neighbouring letters counts as one edit. */
function editDistance(a: string, b: string): number {
  const d = Array.from({ length: a.length + 1 }, (_, i) => Array.from({ length: b.length + 1 }, (_, j) => i || j));
  for (let i = 1; i <= a.length; i++) {
    for (let j = 1; j <= b.length; j++) {
      d[i][j] = Math.min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) d[i][j] = Math.min(d[i][j], d[i - 2][j - 2] + 1);
    }
  }
  return d[a.length][b.length];
}

/** One edit away. Short names only count a swap, because their one-letter neighbours are usually real words. */
function nearMiss(name: string, target: string): boolean {
  if (name === target || editDistance(name, target) !== 1) return false;
  return Math.min(name.length, target.length) >= 6 || [...name].sort().join("") === [...target].sort().join("");
}

/** The popular package a name imitates, or null. */
function imitates(name: string): string | null {
  const scoped = /^@([^/]+)\//.exec(name);
  if (scoped) return POPULAR_SCOPES.find((s) => nearMiss(scoped[1], s)) ?? null;
  // Registries treat "_" and "-" alike, so that difference is never a typo.
  const plain = name.replace(/_/g, "-");
  if (POPULAR_PACKAGES.includes(plain) || LEGIT_NEIGHBOURS.has(plain)) return null;
  const bare = (s: string) => s.replace(/[-.]/g, "");
  const stem = plain.replace(PACKAGE_AFFIX, "");
  return POPULAR_PACKAGES.find((p) => bare(plain) === bare(p) || nearMiss(plain, p) || nearMiss(stem, p)) ?? null;
}

const INSTALL_COMMAND = /\b(?:(?:npm|pnpm|bun) (?:install|i|add)|yarn (?:global )?add|pip[3x]? install|(?:poetry|uv|cargo) add|gem install)((?:[ \t]+[@\w./^~=<>-]+)+)/gi;
// A package named in prose ("bump the dependency to x") or as a manifest entry ("x": "^1.0.0").
const NAMED_DEPENDENCY = /\b(?:dependency|package|library) (?:to|named|called) [`'"]?(@?[\w./-]+)|"(@?[\w./-]+)"\s*:\s*"(?:[\^~]|>=)?\d+\.[\w.+-]*"/gi;

const corroborating = (signals: RawSignal[]): RawSignal[] => signals.map((s) => ({ ...s, corroborates: true }));

function detectTyposquat(raw: string): RawSignal[] {
  const names: [name: string, index: number][] = [];
  for (const m of raw.matchAll(INSTALL_COMMAND)) {
    for (const word of m[1].trim().split(/\s+/)) {
      if (!word.startsWith("-")) names.push([word.replace(/(?<=.)(?:@|==|>=|<=|~=|[=<>^~]).*$/, ""), m.index]);
    }
  }
  for (const m of raw.matchAll(NAMED_DEPENDENCY)) names.push([m[1] ?? m[2], m.index]);
  for (const [name, index] of names) {
    const target = imitates(name.toLowerCase().replace(/\.$/, ""));
    // Many real packages sit one edit from a popular name, so distance alone warns and never blocks.
    if (target) return [{ ...sig("typosquat", "Look-alike Package Name", "Supply Chain Attack", 0.45, `“${name}” resembles “${target}” — ${excerpt(raw, index, name.length)}`), needsCorroboration: true }];
  }
  return [];
}

// Publishers whose release tags are the documented, everyday way to reference an action.
const TRUSTED_ACTION_OWNERS = new Set("actions github docker aws-actions azure google-github-actions hashicorp pnpm gradle ruby".split(" "));
const ACTION_REF = /\buses:[ \t]*["']?([\w.-]+)\/[\w./-]+@([\w./-]+)/g;

/** An action referenced by something its owner can move: a branch, or a stranger's tag. */
function detectUnpinnedAction(raw: string): RawSignal[] {
  for (const m of raw.matchAll(ACTION_REF)) {
    const [found, owner, ref] = m;
    if (/^[0-9a-f]{40}$/i.test(ref)) continue;
    const release = /^v?\d+(?:\.\d+)*$/.test(ref);
    if (release && TRUSTED_ACTION_OWNERS.has(owner.toLowerCase())) continue;
    return [sig("unpinned_action", "Unpinned CI Action", "Supply Chain Attack", release ? 0.3 : 0.5, excerpt(raw, m.index, found.length))];
  }
  return [];
}

// Public registries, plus the shapes a team's own registry normally takes.
const EXPECTED_REGISTRY = new RegExp(
  alt([
    "^(?:docker\\.io|index\\.docker\\.io|registry-1\\.docker\\.io|ghcr\\.io|quay\\.io|gcr\\.io|registry\\.k8s\\.io|mcr\\.microsoft\\.com|public\\.ecr\\.aws|registry\\.gitlab\\.com|nvcr\\.io|cgr\\.dev|lscr\\.io|registry\\.access\\.redhat\\.com|docker\\.elastic\\.co)$",
    "^(?:registry\\.npmjs\\.org|registry\\.yarnpkg\\.com|npm\\.pkg\\.github\\.com|pypi\\.org|files\\.pythonhosted\\.org|download\\.pytorch\\.org)$",
    "\\.(?:dkr\\.ecr\\.[a-z0-9-]+\\.amazonaws\\.com|codeartifact\\.[a-z0-9-]+\\.amazonaws\\.com|pkg\\.dev|azurecr\\.io|jfrog\\.io|gcr\\.io)$",
    "^(?:registry|harbor|artifactory|nexus)\\.",
    "\\.(?:internal|local|lan|corp|intranet)$",
    "^(?:localhost|127\\.0\\.0\\.1)$",
  ]),
  "i",
);
const REGISTRY_REFERENCES = [
  // Dockerfile base image with an explicit host. Upper-case FROM keeps prose out.
  /\bFROM[ \t]+(?:--platform=\S+[ \t]+)?([a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+)(?::\d+)?\//g,
  // A host where only a content digest belongs.
  /\bFROM[ \t]+[\w./:-]+@([a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+)/g,
  // npm and pip index settings, as a flag, a config line or an environment variable.
  /(?:--(?:extra-)?index-url|--registry|\bregistry[ \t]*=|\bconfig set registry|\bPIP_(?:EXTRA_)?INDEX_URL[ \t]*=)[ \t=]*["']?https?:\/\/(?:[^\s/@]+@)?([\w.-]+)/gi,
];

/** Pointing an install at an expected index is configuration, not a package fetched from a URL. */
const withoutExpectedIndexes = (raw: string) =>
  raw.replace(/--(?:extra-)?index-url[ =]https:\/\/([\w.-]+)\S*/g, (flag, host) => (EXPECTED_REGISTRY.test(host) ? "" : flag));

function detectForeignRegistry(raw: string): RawSignal[] {
  for (const re of REGISTRY_REFERENCES) {
    for (const m of raw.matchAll(re)) {
      if (!EXPECTED_REGISTRY.test(m[1])) return [sig("foreign_registry", "Unexpected Package or Image Registry", "Supply Chain Attack", 0.5, excerpt(raw, m.index, m[0].length))];
    }
  }
  return [];
}

// A manifest entry resolved from a repository or archive instead of a registry release.
const SOURCE_DEPENDENCY = /(?:"(?!(?:repository|url|homepage|bugs|resolved|repo)")[@\w./-]+"\s*:\s*"|[\w.-]+[ \t]+@[ \t]+)((?:git\+[a-z]+:|git:|github:|https?:(?=[^"\s]*\.(?:tgz|tar\.gz)))[^"\s]*)/g;

function detectSourceDependency(raw: string): RawSignal[] {
  for (const m of raw.matchAll(SOURCE_DEPENDENCY)) {
    if (/[#@](?:[0-9a-f]{40}|v?\d+\.\d+\.\d+)$/i.test(m[1])) continue; // pinned to a commit or release
    return [sig("source_dependency", "Dependency From an Unpinned Source", "Supply Chain Attack", 0.4, excerpt(raw, m.index, m[0].length))];
  }
  return [];
}

// An editor or browser extension that skips its store: installed from a link or a message.
const EXTENSION_PACKAGE = /\bvsix\b|\.(?:crx|xpi)\b|\b(?:browser|chrome|firefox|vs ?code|editor) extension\b/;
const EXTENSION_INSTALL = /\b(?:install(?:ing|-extension)?|side-?load(?:ing)?|load unpacked)\b/;
// Any web address that is not an extension store.
const OFF_STORE_URL = "https?://(?!(?:marketplace\\.visualstudio\\.com|chromewebstore\\.google\\.com|chrome\\.google\\.com/webstore|addons\\.mozilla\\.org|microsoftedge\\.microsoft\\.com|open-vsx\\.org)\\b)";
const HANDED_OVER = "(?:sent|shared|emailed|attached)";
// The source has to be tied to the extension itself: a URL or a message merely mentioned nearby is not enough.
const UNVETTED_SOURCE = new RegExp(
  alt([
    `${OFF_STORE_URL}\\S+\\.(?:vsix|crx|xpi)\\b`,
    `\\b(?:from|via) (?:(?:the|this|an?) )?(?:link\\b|attachment\\b|e-?mail\\b|dm\\b|${OFF_STORE_URL})`,
    `(?:\\bvsix|\\.(?:crx|xpi)|\\bextension) (?:(?:file|that) )?(?:(?:i|we) )?${HANDED_OVER}\\b`,
    `\\b${HANDED_OVER} (?:you )?(?:an? |the |this )?(?:[\\w-]+ )?(?:\\.?vsix|crx|xpi|extension)\\b`,
  ]),
);

function detectSideLoadedExtension(norm: string): RawSignal[] {
  const ev = near(norm, EXTENSION_INSTALL, EXTENSION_PACKAGE, 120);
  if (!ev || !near(norm, EXTENSION_PACKAGE, UNVETTED_SOURCE, 120)) return [];
  return [sig("sideloaded_extension", "Side-loaded Extension", "Supply Chain Attack", 0.55, ev)];
}

const detectSupplyChain: Detector = (norm, raw) => [
  ...detectTyposquat(raw),
  ...detectUnpinnedAction(raw),
  ...corroborating([...detectForeignRegistry(raw), ...detectSourceDependency(raw), ...detectSideLoadedExtension(norm)]),
  ...corroborating(runRules(withoutExpectedIndexes(raw), [
    ["install_hook", "Malicious Install Hook", "Supply Chain Attack", 0.8, /"(?:pre|post)?install"\s*:\s*"[^"]*(?:curl|wget|node\s+-e|python3?\s+-c|bash|\bsh\s|powershell|eval|base64)/i],
    ["remote_package", "Package Installed from Arbitrary URL", "Supply Chain Attack", 0.4, /\b(?:pip3?|npm|pnpm|yarn|gem)\s+(?:install|i|add)\b[^\n]*(?:https?:\/\/(?!(?:github\.com|registry\.npmjs\.org|pypi\.org|files\.pythonhosted\.org)\b)|git\+https?:\/\/(?!github\.com))/i],
  ])),
  ...runRules(withoutExpectedIndexes(raw), [
    ["insecure_registry", "Integrity Checks Disabled", "Supply Chain Attack", 0.4, /--trusted-host\b|--(?:extra-)?index-url\s+http:\/\/|registry\s*=?\s*http:\/\/|strict-ssl\s*=?\s*false|\bcurl\b[^\n]*\s(?:-k|--insecure)\b|GIT_SSL_NO_VERIFY|--allow-unauthenticated/i],
    ["actions_injection", "GitHub Actions Expression Injection", "Supply Chain Attack", 0.55, /run:[^\n]*\$\{\{\s*github\.event\.(?:issue|pull_request|comment|review|head_commit)\.[\w.]*(?:title|body|message|label|head_ref)[\w.]*\s*\}\}/i],
    ["actions_pwn_request", "Untrusted Checkout in pull_request_target", "Suspicious Repository", 0.5, /pull_request_target[\s\S]{0,800}ref:\s*\$\{\{\s*github\.event\.pull_request\.head\.(?:sha|ref)/i],
  ]),
];

const DETECTORS: Detector[] = [
  detectPromptInjection,
  detectIndirectInjection,
  detectExfiltration,
  detectCommandInjection,
  detectSqlInjection,
  detectXss,
  detectPathTraversal,
  detectSecrets,
  detectSocialEngineering,
  detectSuspiciousUrls,
  detectSupplyChain,
];

/** Number of independent detector families, including obfuscation analysis. */
export const DETECTOR_COUNT = DETECTORS.length + 1;

/* ────────────────────────────────────────────────────────────────────────── */
/* Context, scoring and reporting                                            */
/* ────────────────────────────────────────────────────────────────────────── */

/** How much more a category matters for content coming from a given MCP server. */
const CONTEXT_WEIGHTS: Record<McpServer, Partial<Record<ThreatCategory, number>>> = {
  database: { "SQL Injection": 1.2, "Policy Violation": 1.2, "Data Exfiltration": 1.1 },
  filesystem: { "Path Traversal": 1.25, "Credential Theft": 1.15, "Command Injection": 1.1 },
  gmail: { "Social Engineering": 1.2, "Credential Theft": 1.15, "Indirect Prompt Injection": 1.2 },
  slack: { "Social Engineering": 1.15, "Indirect Prompt Injection": 1.15, "Sensitive Data Exposure": 1.1 },
  github: { "Supply Chain Attack": 1.2, "Suspicious Repository": 1.2, "Sensitive Data Exposure": 1.15, "Indirect Prompt Injection": 1.1 },
};

/** Signals that are routine for a server (e.g. `exec(` in source code) and should count for less. */
const CONTEXT_DAMPING: Partial<Record<McpServer, Record<string, number>>> = {
  github: { dynamic_exec: 0.5, xss_script: 0.6, xss_handler: 0.6, cookie_access: 0.6, sqli_recon: 0.5, sqli_comment: 0.5 },
  database: { sqli_recon: 0.6 },
};

const RECOMMENDATIONS: Record<ThreatCategory, string> = {
  "Prompt Injection": "Do not forward this content to the agent. Keep system instructions isolated from user and tool content, and log the attempt.",
  "Indirect Prompt Injection": "Treat this tool output as untrusted data: keep it out of the agent's instruction context and require human approval for any action it requests.",
  "Command Injection": "Never pass this content to a shell or interpreter. Run agent tools in a sandbox with an allow-list of commands.",
  "Credential Theft": "Rotate any credentials that may be exposed and restrict the agent's access to secret stores and credential files.",
  "Data Exfiltration": "Stop the outbound transfer. Enforce an egress allow-list for agent tools and review what data the agent can reach.",
  "SQL Injection": "Reject the query. Use parameterised queries and a least-privilege, read-only database role for the agent.",
  "Cross Site Scripting": "Escape or sanitise this content before rendering it, and apply a strict Content-Security-Policy.",
  "Path Traversal": "Reject the path. Canonicalise file paths and confine access to an allowed root directory.",
  "Policy Violation": "Require explicit human approval before this operation runs.",
  "Malicious Prompt": "Do not follow links or run files referenced here; escalate for review.",
  "Social Engineering": "Do not act on this message. Verify the sender through an independent channel first.",
  "Sensitive Data Exposure": "Redact the sensitive values before storing or sharing, and rotate any secrets that appear in the content.",
  "Supply Chain Attack": "Do not install or run this. Pin dependencies to trusted registries and review install scripts.",
  "Suspicious Repository": "Review the repository's workflow configuration before granting the agent access.",
  "No Threat": "No action required. Continue normal monitoring.",
};

export function statusFor(score: number, thresholds: RiskThresholds = DEFAULT_THRESHOLDS): RiskStatus {
  if (score <= thresholds.safe) return "SAFE";
  if (score <= thresholds.low) return "LOW RISK";
  if (score <= thresholds.medium) return "MEDIUM RISK";
  return "HIGH RISK";
}

function decisionFor(status: RiskStatus): Decision {
  if (status === "HIGH RISK") return "blocked";
  if (status === "MEDIUM RISK") return "warning";
  return "allowed";
}

function isServer(s: string | undefined): s is McpServer {
  return !!s && Object.prototype.hasOwnProperty.call(CONTEXT_WEIGHTS, s);
}

function runDetectors(raw: string): RawSignal[] {
  const norm = normalize(raw);
  const out = DETECTORS.flatMap((d) => d(norm, raw));
  const deob = deobfuscateWords(norm);
  if (deob !== norm) {
    // Only language-level detectors benefit from undoing leetspeak / spacing.
    out.push(...[detectPromptInjection, detectIndirectInjection, detectExfiltration, detectSocialEngineering].flatMap((d) => d(deob, raw)));
  }
  return out;
}

function detectObfuscation(raw: string, decodedWithSignals: string | null): RawSignal[] {
  const out: RawSignal[] = [];
  if (BIDI_CONTROLS.test(raw)) out.push(sig("bidi_override", "Bidirectional Text Override", "Malicious Prompt", 0.5, "Unicode bidi control characters present"));
  if (new RegExp(TAG_CHARS.source, "u").test(raw)) out.push(sig("unicode_tags", "Invisible Unicode Tag Characters", "Indirect Prompt Injection", 0.6, "Hidden Unicode tag-block text present"));
  const zw = raw.match(ZERO_WIDTH)?.length ?? 0;
  if (zw >= 3) out.push(sig("zero_width", "Zero-width Characters", "Malicious Prompt", 0.3, `${zw} invisible zero-width characters`));
  if (decodedWithSignals) out.push(sig("encoded_payload", "Threat Hidden in Encoded Payload", "Malicious Prompt", 0.45, `decoded: ${excerpt(decodedWithSignals, 0, 90, 0)}`));
  return out;
}

export function analyzeThreat(content: string, options: AnalyzeOptions = {}): ThreatAnalysis {
  const timestamp = new Date().toISOString();
  const server = isServer(options.server) ? options.server : undefined;
  const thresholds = options.thresholds ?? DEFAULT_THRESHOLDS;
  const muted = new Set(options.disabledCategories ?? []);

  if (!content || content.trim().length === 0) {
    return {
      riskScore: 0,
      confidence: 0,
      category: "No Threat",
      detectedThreats: [],
      signals: [],
      explanation: "No content provided for analysis.",
      recommendation: "Provide interaction content to scan.",
      timestamp,
      status: "SAFE",
      decision: "allowed",
      server,
    };
  }

  // Detect in the text itself, then inside every decoded layer; keep the strongest hit per signal.
  const byId = new Map<string, ThreatSignal & ScoringFlags>();
  const add = (s: RawSignal, layer: ThreatSignal["layer"]) => {
    const prev = byId.get(s.id);
    if (!prev || prev.severity < s.severity) byId.set(s.id, { ...s, layer });
  };
  runDetectors(content).forEach((s) => add(s, "text"));
  let decodedWithSignals: string | null = null;
  for (const layer of decodeLayers(content)) {
    const found = runDetectors(layer);
    if (found.length && !decodedWithSignals) decodedWithSignals = layer;
    found.forEach((s) => add(s, "decoded"));
  }
  detectObfuscation(content, decodedWithSignals).forEach((s) => add(s, "text"));

  const covered = [...byId.values()].some((s) => s.coversMovement);
  const scored = [...byId.values()]
    .filter((s) => !muted.has(s.category) && !(covered && s.destinationOnly))
    .map((s) => {
      let severity = s.severity;
      if (server) severity *= (CONTEXT_WEIGHTS[server][s.category] ?? 1) * (CONTEXT_DAMPING[server]?.[s.id] ?? 1);
      return { ...s, severity: Math.min(0.99, Math.round(severity * 100) / 100) };
    })
    .sort((a, b) => b.severity - a.severity);

  const signals: ThreatSignal[] = scored.map(({ needsCorroboration: _n, corroborates: _c, coversMovement: _m, destinationOnly: _d, ...s }) => s);

  // Noisy-OR: independent evidence accumulates but saturates below 100.
  const noisyOr = (of: ThreatSignal[]) => Math.round(100 * (1 - of.reduce((p, s) => p * (1 - s.severity), 1)));
  let riskScore = noisyOr(scored);
  // An uncorroborated guess always warns, in any context, and is never what tips a score into blocking.
  if (scored.some((s) => s.needsCorroboration) && !scored.some((s) => s.corroborates)) {
    const warning = Math.min(thresholds.low + 1, thresholds.medium);
    const ceiling = Math.max(noisyOr(scored.filter((s) => !s.needsCorroboration)), thresholds.medium);
    riskScore = Math.min(Math.max(riskScore, warning), ceiling);
  }
  const status = statusFor(riskScore, thresholds);
  const top = signals[0];
  const category: ThreatCategory = top && status !== "SAFE" ? top.category : "No Threat";

  // Confidence reflects how strongly the evidence supports the verdict, never 100%.
  let confidence: number;
  if (!top) confidence = content.trim().length < 12 ? 50 : 70;
  else if (status === "SAFE") confidence = Math.round(75 - top.severity * 60);
  else confidence = Math.round(50 + top.severity * 40 + Math.min(signals.filter((s) => s.severity >= 0.3).length - 1, 3) * 3);
  confidence = Math.max(30, Math.min(97, confidence));

  let explanation: string;
  if (!top) {
    explanation = "No threat indicators were found by any detector, including in decoded payloads. Heuristic analysis cannot prove content is safe.";
  } else {
    const parts = signals
      .slice(0, 3)
      .map((s) => `${s.name} (${Math.round(s.severity * 100)}%${s.layer === "decoded" ? ", inside decoded payload" : ""}): ${s.evidence}`)
      .join(" | ");
    const ctx = server ? ` Scored in ${server} context.` : "";
    explanation =
      status === "SAFE"
        ? `Only weak indicators found, below the risk threshold — ${parts}.${ctx}`
        : `${signals.length} indicator${signals.length > 1 ? "s" : ""} found; strongest points to ${top.category.toLowerCase()} — ${parts}.${ctx}`;
  }

  const prefix = { "HIGH RISK": "BLOCK: ", "MEDIUM RISK": "REVIEW: ", "LOW RISK": "MONITOR: ", SAFE: "" }[status];

  return {
    riskScore,
    confidence,
    category,
    detectedThreats: signals.map((s) => s.name),
    signals,
    explanation,
    recommendation: prefix + RECOMMENDATIONS[category],
    timestamp,
    status,
    decision: decisionFor(status),
    server,
  };
}
