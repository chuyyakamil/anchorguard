// Registers AnchorGuard's deterministic security operations as Open Agentic Web site actions.
// Only names listed in agent-manifest.json -> actions.agentTools become website_* model tools.
// All read & write actions use purely local state or GET requests (zero POST during tool execution),
// while apply_security_patch is marked "irreversible" so the runtime always opens a confirmation modal first.

import { Workbench } from "./js/workbench.js";

const RULE_IDS = [
  "AG001", "AG002", "AG003", "AG004", "AG005", "AG006",
  "AG007", "AG008", "AG009", "AG010", "AG011", "AG012",
];
const SAMPLE_IDS = ["vault-cpi", "remaining-accounts", "token2022-fee", "realloc-alias"];

class AnchorGuardSiteActions {
  static registerActions(actions) {
    actions.register(AnchorGuardSiteActions.getWorkbenchStateAction());
    actions.register(AnchorGuardSiteActions.listRulesAction());
    actions.register(AnchorGuardSiteActions.explainRuleAction());
    actions.register(AnchorGuardSiteActions.scanSourceAction());
    actions.register(AnchorGuardSiteActions.loadSampleAction());
    actions.register(AnchorGuardSiteActions.applySecurityPatchAction());
  }

  static async readyWorkbench() {
    const wb = Workbench.instance;
    if (wb?.readyPromise) {
      await wb.readyPromise;
    }
    return wb;
  }

  static getWorkbenchStateAction() {
    return {
      name: "get_workbench_state",
      description: "Read the active file name, loaded Anchor sample ID, line count, available built-in samples, rule count, and latest AST scan summary.",
      effect: "read",
      inputSchema: {
        type: "object",
        properties: {},
        additionalProperties: false,
      },
      execute: async () => {
        const wb = await AnchorGuardSiteActions.readyWorkbench();
        return wb.readState();
      },
    };
  }

  static listRulesAction() {
    return {
      name: "list_rules",
      description: "List all 12 deterministic AnchorGuard Solana/Anchor security detectors (AG001 through AG012) with severity, CWE, and summary.",
      effect: "read",
      inputSchema: {
        type: "object",
        properties: {},
        additionalProperties: false,
      },
      execute: async () => {
        const wb = await AnchorGuardSiteActions.readyWorkbench();
        if (wb.rules.length > 0) {
          return {
            ok: true,
            count: wb.rules.length,
            rules: wb.rules.map((r) => ({
              id: r.id,
              slug: r.slug,
              title: r.title,
              severity: r.severity,
              cwe: r.cwe,
              anchor_class: r.anchor_class,
              summary: r.summary,
            })),
          };
        }
        const res = await fetch("./api/rules");
        if (!res.ok) return { ok: false, reason: `HTTP ${res.status}` };
        const data = await res.json();
        return { ok: true, count: data.count, rules: data.rules };
      },
    };
  }

  static explainRuleAction() {
    return {
      name: "explain_rule",
      description: "Return full documentation, CWE mapping, vulnerable pattern, safe Anchor 0.30+ pattern, and remediation for a rule AG001-AG012.",
      effect: "read",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["ruleId"],
        properties: {
          ruleId: {
            type: "string",
            enum: RULE_IDS,
            description: "AnchorGuard rule ID (AG001 through AG012).",
          },
        },
      },
      execute: async (args) => {
        const wb = await AnchorGuardSiteActions.readyWorkbench();
        const cached = wb.rules.find((r) => r.id.toUpperCase() === String(args.ruleId).toUpperCase());
        if (cached) return { ok: true, rule: cached };
        const res = await fetch(`./api/rules/${encodeURIComponent(args.ruleId)}`);
        if (!res.ok) return { ok: false, reason: `Unknown rule ${args.ruleId}` };
        const rule = await res.json();
        return { ok: true, rule };
      },
    };
  }

  static scanSourceAction() {
    return {
      name: "scan_source",
      description: "Run AnchorGuard's deterministic Rust syn-AST security scanner on a built-in Anchor sample, the current editor buffer, or custom Rust source code. Returns exact file:line:col findings, CWEs, and patch hints.",
      effect: "read",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["sampleId"],
        properties: {
          sampleId: {
            type: "string",
            enum: [...SAMPLE_IDS, "current"],
            description: "Which target to scan: vault-cpi, remaining-accounts, token2022-fee, realloc-alias, or current editor buffer.",
          },
          source: {
            type: "string",
            description: "Optional custom Solana/Anchor Rust source code to scan instead of sampleId.",
          },
        },
      },
      execute: async (args) => {
        const wb = await AnchorGuardSiteActions.readyWorkbench();
        const customSource = typeof args.source === "string" ? args.source.trim() : "";
        const looksLikeRust = customSource.includes("fn ")
          || customSource.includes("struct ")
          || customSource.includes("use ")
          || customSource.includes("#[");

        if (looksLikeRust) {
          const report = await wb.scanSourceGet(customSource, "custom.rs");
          if (!report) return { ok: false, reason: "Custom source scan failed." };
          return { ok: true, report };
        }
        if (args.sampleId === "current") {
          return wb.scanCurrent({ viaPost: false });
        }
        const report = await wb.scanSampleGet(args.sampleId);
        if (!report) return { ok: false, reason: `Failed to scan sample '${args.sampleId}'.` };
        return { ok: true, report };
      },
    };
  }

  static loadSampleAction() {
    return {
      name: "load_sample",
      description: "Load one of the four built-in vulnerable Anchor 0.30+ samples (vault-cpi, remaining-accounts, token2022-fee, realloc-alias) into the workbench editor and scan it.",
      effect: "write",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["sampleId"],
        properties: {
          sampleId: {
            type: "string",
            enum: SAMPLE_IDS,
            description: "Built-in sample identifier to load into the editor.",
          },
        },
      },
      execute: async (args) => {
        const wb = await AnchorGuardSiteActions.readyWorkbench();
        return wb.loadSample(args.sampleId, true);
      },
    };
  }

  static applySecurityPatchAction() {
    return {
      name: "apply_security_patch",
      description: "Replace the Rust source code in the workbench editor with a hardened Anchor 0.30+ security patch. Because this overwrites the current editor buffer, the browser asks the user to confirm before running.",
      effect: "irreversible",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["ruleId", "summary"],
        properties: {
          ruleId: {
            type: "string",
            enum: RULE_IDS,
            description: "Primary AnchorGuard rule ID addressed by the patch (AG001-AG012).",
          },
          summary: {
            type: "string",
            minLength: 1,
            maxLength: 300,
            description: "Short plain-language summary of the security fix being applied.",
          },
          sampleId: {
            type: "string",
            enum: SAMPLE_IDS,
            description: "Optional built-in sample ID whose verified safe patch should be applied.",
          },
          patchedSource: {
            type: "string",
            maxLength: 20000,
            description: "Optional replacement Rust source code to write into the editor.",
          },
        },
      },
      execute: async (args) => {
        const wb = await AnchorGuardSiteActions.readyWorkbench();
        const sampleId = args.sampleId || wb.activeSampleId;
        return wb.applyPatch({
          sampleId,
          ruleId: args.ruleId,
          summary: args.summary,
          patchedSource: args.patchedSource,
        });
      },
    };
  }
}

export const registerActions = AnchorGuardSiteActions.registerActions;
