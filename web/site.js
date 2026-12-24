// Mounts the official Open Agentic Web browser runtime into #agent-app
// and wires an explicit confirmation dialog for irreversible patch edits.

import { Workbench } from "./js/workbench.js";
import { ChatFollow } from "./chat-follow.js";

export class AssistantMount {
  static GREETING = "I'm AnchorGuard's security assistant. Ask me to scan the current Solana/Anchor program, inspect rules AG001–AG010, load one of the 3 vulnerable samples, or prepare a defensive Anchor 0.30+ patch.";

  static DIALOGS = {
    apply_security_patch: {
      title: "Apply security patch to editor?",
      sentence: "This will overwrite the current Rust source buffer in the workbench editor with the proposed patch.",
      confirm: "Apply patch to editor",
      decline: "Keep current code",
    },
  };

  static async start() {
    const status = document.querySelector("#assistant-status");
    const siteBase = new URL("./", import.meta.url).href;
    try {
      const { boot } = await import("./runtime/index.js");
      const booted = await boot("#agent-app", {
        originUrl: siteBase,
        sandboxWorkerUrl: new URL("runtime/sandbox-worker.js", siteBase).href,
      });
      AssistantMount.engine = booted.engine;
      AssistantMount.defaultReview = booted.engine.onActionConfirm;
      booted.engine.onActionConfirm = AssistantMount.review;
      AssistantMount.defaultConsent = booted.engine.onConsent;
      booted.engine.onConsent = AssistantMount.consent;

      ChatFollow.start(document.querySelector("#agent-app"));
      const needsKey = AssistantMount.needsKey(booted.engine);
      if (status) {
        status.textContent = needsKey
          ? "Assistant runtime ready (BYOK). Add your AI provider key under ⚙ AI model settings, or use the deterministic AST workbench above with zero API key."
          : "Assistant connected to AnchorGuard workbench.";
      }
      if (!needsKey) {
        AssistantMount.greet();
      }
      return booted.engine;
    } catch (error) {
      if (status) {
        status.textContent = "Assistant runtime unavailable. The deterministic AST workbench above remains fully operational.";
      }
      console.error("AnchorGuard assistant startup failed", error);
      return null;
    }
  }

  static needsKey(engine) {
    return !engine.mockLLM
      && !engine.publisherFundedLLM
      && (!engine.byokKey || engine.byokKey === "demo");
  }

  static greet() {
    const first = document.querySelector("#ns-msgs .ns-msg.bot");
    if (first) {
      first.textContent = AssistantMount.GREETING;
    }
  }

  static async review(items) {
    let confirmed = false;
    const pageOrigin = new URL(document.URL).origin;
    if (items.length > 1) {
      for (const item of items) {
        if (item.origin === pageOrigin && Object.hasOwn(AssistantMount.DIALOGS, item.action)) {
          throw new Error(`Nothing ran. "${AssistantMount.DIALOGS[item.action].confirm}" requires its own confirmation.`);
        }
      }
    }
    const own = items.length === 1 && items[0].origin === pageOrigin;
    if (own && Object.hasOwn(AssistantMount.DIALOGS, items[0].action)) {
      const content = AssistantMount.dialogContent(items[0]);
      confirmed = await new Promise((resolve) => AssistantMount.openDialog(content, resolve));
    } else {
      confirmed = await AssistantMount.defaultReview(items);
    }
    AssistantMount.keepFocusInChat();
    return confirmed;
  }

  static async consent(info) {
    const answer = AssistantMount.defaultConsent(info);
    AssistantMount.focusConsentCard();
    const decision = await answer;
    AssistantMount.keepFocusInChat();
    return decision;
  }

  static focusConsentCard() {
    const cards = document.querySelectorAll("#ns-msgs .ns-consent");
    const card = cards[cards.length - 1];
    const title = card ? card.querySelector(".ns-consent-title") : null;
    if (!title) return;
    card.setAttribute("role", "group");
    card.setAttribute("aria-label", title.textContent);
    const active = document.activeElement;
    if (active && active !== document.body && !active.closest("#agent-app")) return;
    title.tabIndex = -1;
    title.focus();
  }

  static dialogContent(item) {
    const args = item.arguments || {};
    const wb = Workbench.instance;
    const details = {
      "Target file": wb?.activeFile || "programs/src/lib.rs",
      "Rule ID": args.ruleId || "unspecified",
      "Patch summary": args.summary || "Replace editor source",
    };
    if (args.sampleId) {
      details["Sample ID"] = args.sampleId;
    }
    if (args.patchedSource) {
      const preview = String(args.patchedSource);
      details["Patched source"] = preview.length > 160 ? `${preview.slice(0, 160)}…` : preview;
    }
    return {
      ...AssistantMount.DIALOGS[item.action],
      details,
      exact: `${item.action} on ${item.origin} (${item.effect})\n${JSON.stringify(args, null, 2)}`,
    };
  }

  static openDialog(content, resolve) {
    const dialog = document.createElement("dialog");
    dialog.className = "assistant-review";
    dialog.setAttribute("aria-labelledby", "assistant-review-title");

    const heading = document.createElement("h2");
    heading.id = "assistant-review-title";
    heading.textContent = content.title;
    heading.tabIndex = -1;
    heading.autofocus = true;

    const sentence = document.createElement("p");
    sentence.textContent = content.sentence;

    const dl = document.createElement("dl");
    for (const [label, value] of Object.entries(content.details)) {
      const dt = document.createElement("dt");
      dt.textContent = label;
      const dd = document.createElement("dd");
      dd.textContent = String(value);
      dl.append(dt, dd);
    }

    const exact = document.createElement("details");
    const exactSummary = document.createElement("summary");
    exactSummary.textContent = "Technical details";
    const exactPre = document.createElement("pre");
    exactPre.textContent = content.exact;
    exact.append(exactSummary, exactPre);

    const actions = document.createElement("div");
    actions.className = "dialog-actions";

    const declineBtn = document.createElement("button");
    declineBtn.type = "button";
    declineBtn.className = "assistant-decline";
    declineBtn.textContent = content.decline;
    declineBtn.addEventListener("click", () => dialog.close("decline"));

    const confirmBtn = document.createElement("button");
    confirmBtn.type = "button";
    confirmBtn.textContent = content.confirm;
    confirmBtn.addEventListener("click", () => dialog.close("confirm"));

    actions.append(declineBtn, confirmBtn);
    dialog.addEventListener("close", () => {
      const ok = dialog.returnValue === "confirm";
      dialog.remove();
      resolve(ok);
    });
    dialog.append(heading, sentence, dl, exact, actions);
    document.body.append(dialog);
    dialog.showModal();
  }

  static keepFocusInChat() {
    if (document.activeElement === document.body || document.activeElement === null) {
      document.querySelector("#ns-input")?.focus();
    }
  }
}

if (typeof window !== "undefined") {
  await AssistantMount.start();
}
