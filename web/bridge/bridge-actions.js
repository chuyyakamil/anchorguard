// Read-only security analysis actions shared across the Open Agentic Web action bridge.
// Runs in a hidden frame on AnchorGuard's origin; never exposes private state or writes.

const API_BASE = new URL("../", import.meta.url).href.replace(/\/$/, "");
const RULE_IDS = [
  "AG001", "AG002", "AG003", "AG004", "AG005", "AG006",
  "AG007", "AG008", "AG009", "AG010", "AG011", "AG012",
];
const SAMPLE_IDS = ["vault-cpi", "remaining-accounts", "token2022-fee", "realloc-alias"];

class BridgeActions {
  // Public read-only security scanning and rule catalog lookups carry no private session data.
  static CALLERS = ["*"];

  static registerActions(actions) {
    actions.register({
      name: "list_rules",
      description: "List all 12 deterministic AnchorGuard Solana/Anchor security rules (AG001-AG012).",
      effect: "read",
      availability: "bridge",
      callerOrigins: BridgeActions.CALLERS,
      inputSchema: {
        type: "object",
        properties: {},
        additionalProperties: false,
      },
      execute: async () => {
        const res = await fetch(`${API_BASE}/api/rules`);
        if (!res.ok) return { ok: false, reason: `HTTP ${res.status}` };
        const data = await res.json();
        return { ok: true, count: data.count, rules: data.rules };
      },
    });

    actions.register({
      name: "explain_rule",
      description: "Return CWE mapping, vulnerability description, and safe Anchor 0.30+ pattern for a rule AG001-AG012.",
      effect: "read",
      availability: "bridge",
      callerOrigins: BridgeActions.CALLERS,
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["ruleId"],
        properties: {
          ruleId: {
            type: "string",
            enum: RULE_IDS,
            description: "AnchorGuard rule identifier (AG001 through AG012).",
          },
        },
      },
      execute: async (args) => {
        const res = await fetch(`${API_BASE}/api/rules/${encodeURIComponent(args.ruleId)}`);
        if (!res.ok) return { ok: false, reason: `Unknown rule ${args.ruleId}` };
        const rule = await res.json();
        return { ok: true, rule };
      },
    });

    actions.register({
      name: "scan_source",
      description: "Run AnchorGuard's deterministic Rust syn-AST analyzer on a built-in sample or Rust source snippet.",
      effect: "read",
      availability: "bridge",
      callerOrigins: BridgeActions.CALLERS,
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["sampleId"],
        properties: {
          sampleId: {
            type: "string",
            enum: SAMPLE_IDS,
            description: "Built-in Anchor sample ID to scan when custom source is omitted.",
          },
          source: {
            type: "string",
            description: "Optional Solana/Anchor Rust source code to analyze.",
          },
        },
      },
      execute: async (args) => {
        const useCustom = typeof args.source === "string"
          && (args.source.includes("fn ") || args.source.includes("struct ") || args.source.includes("use "));
        const res = await fetch(`${API_BASE}/api/scan`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(useCustom ? { source: args.source } : { sample: args.sampleId }),
        });
        if (!res.ok) return { ok: false, reason: `Scan failed (HTTP ${res.status})` };
        const report = await res.json();
        return { ok: true, report };
      },
    });
  }
}

export const registerActions = BridgeActions.registerActions;
