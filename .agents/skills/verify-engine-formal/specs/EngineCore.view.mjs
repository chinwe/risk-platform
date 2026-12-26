export const title = "Core Risk Engine (Compiler + Multi-Tenant Overrides + Shadow Isolation)";

const effName = (n) => (n === 3 ? "REJECT" : n === 2 ? "REVIEW" : n === 1 ? "CHALLENGE" : "PASS");

export const state = (v) => {
  if (v.phase === "idle") return "Idle (no ruleset loaded)";
  const flr = v.baseFloor ? "floor" : "std";
  if (v.phase === "compiled") {
    return `Compiled: base=${effName(v.baseDecision)}(${flr}), override=${v.ovrStatus}/${effName(v.ovrDecision)}`;
  }
  if (v.ovrStatus === "shadow" && v.liveEffect !== v.noShadowEffect) {
    return `Shadow override suppressed ${effName(v.noShadowEffect)} to ${effName(v.liveEffect)}`;
  }
  return `Evaluated: live=${effName(v.liveEffect)} (override=${v.ovrStatus})`;
};

export const group = (v) => {
  if (v.phase === "evaluated" && v.ovrStatus === "shadow" && v.liveEffect !== v.noShadowEffect) return "bug";
  if (v.phase === "compiled") return "compiled";
  if (v.phase === "evaluated") return "evaluated";
  return "idle";
};

export const colors = {
  idle: "teal",
  compiled: "blue",
  evaluated: "tan",
  bug: "pink",
};

export const step = (action, from, to) => {
  if (action === "CompileRuleset") {
    const flr = to.baseFloor ? "compliance_floor " : "";
    return `CompileAll accepts ${flr}base ${effName(to.baseDecision)} with ${to.ovrStatus} override (${effName(to.ovrDecision)})`;
  }
  if (action === "EvaluateRequest") {
    if (to.ovrStatus === "shadow" && to.liveEffect !== to.noShadowEffect) {
      return `Evaluate skips active baseline via shadow override and returns ${effName(to.liveEffect)}`;
    }
    return `Evaluate returns ${effName(to.liveEffect)}`;
  }
  if (action === "Done") return "evaluation finished";
  return action;
};
