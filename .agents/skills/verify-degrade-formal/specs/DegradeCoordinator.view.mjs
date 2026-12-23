export const title = "Distributed Degrade Coordinator (2 Pods + Redis Lease Hash)";

const lvlName = (n) => (n === 2 ? "D2" : n === 1 ? "D1" : "NORMAL");

export const state = (v) => {
  const redisMan = lvlName(v.redisLevel["admin:manual"]);
  const cleared = v.adminManualCleared ? "cleared" : "active";
  const aMan = v.manualState.podA > 0 && v.now < v.manualUntil.podA ? "D2" : "off";
  const bMan = v.manualState.podB > 0 && v.now < v.manualUntil.podB ? "D2" : "off";
  const redis = v.redisUp ? "Redis up" : "Redis down";
  if (v.adminManualCleared && v.redisLevel["admin:manual"] > 0) {
    return "Resurrected D2 in Redis after clear";
  }
  return `${redis} | admin:manual=${redisMan} (${cleared}) | podA manual=${aMan}, podB manual=${bMan}`;
};

export const group = (v) => {
  if (v.adminManualCleared && v.redisLevel["admin:manual"] > 0) return "bug";
  if (v.redisLevel["admin:manual"] > 0) return "degraded";
  return "normal";
};

export const colors = {
  normal: "teal",
  degraded: "orange",
  bug: "pink",
};

export const step = (action, from, to) => {
  switch (action) {
    case "AdminSetManualD2": {
      const pod = from.manualState.podA !== to.manualState.podA ? "podA" : "podB";
      return `operator sets manual D2 on ${pod}`;
    }
    case "AdminClearManual": {
      const aCleared = from.manualState.podA !== to.manualState.podA;
      const bCleared = from.manualState.podB !== to.manualState.podB;
      const aTouched =
        aCleared ||
        from.clusterState.podA !== to.clusterState.podA ||
        from.clusterUntil.podA !== to.clusterUntil.podA;
      const bTouched =
        bCleared ||
        from.clusterState.podB !== to.clusterState.podB ||
        from.clusterUntil.podB !== to.clusterUntil.podB;
      const pod = aCleared
        ? "podA"
        : bCleared
          ? "podB"
          : aTouched && !bTouched
            ? "podA"
            : bTouched && !aTouched
              ? "podB"
              : "another replica";
      return `operator clears manual override to NORMAL on ${pod}`;
    }
    case "ReplicaSyncOnce": {
      if (to.redisLevel["admin:manual"] > from.redisLevel["admin:manual"]) {
        const pod = from.manualState.podA > 0 ? "podA" : "podB";
        return `${pod} background SyncOnce re-publishes stale local manual D2 to Redis`;
      }
      if (to.manualState.podA < from.manualState.podA || to.manualState.podB < from.manualState.podB) {
        const pod = to.manualState.podA < from.manualState.podA ? "podA" : "podB";
        return `${pod} background SyncOnce reconciles cleared manual override to NORMAL`;
      }
      return "replica background SyncOnce refreshes leases";
    }
    case "LocalEscalateToD2":
      return "local health probe escalates replica to D2";
    case "LocalRecover":
      return "local health probe recovers replica to NORMAL";
    case "RedisOutage":
      return "Redis becomes unreachable";
    case "RedisRecover":
      return "Redis recovers";
    case "Tick":
      return "time advances one tick";
    case "Done":
      return "time bound reached";
    default:
      return action;
  }
};
