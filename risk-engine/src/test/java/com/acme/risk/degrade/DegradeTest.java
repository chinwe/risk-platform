package com.acme.risk.degrade;

import com.acme.risk.model.RiskAction;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** 降级矩阵与状态机（§11.1 / §11.2，R-13 / R-14）。 */
class DegradeTest {

    private static final DegradeStateMachine.Policy FAST = DegradeStateMachine.Policy.fastForTest();

    @Test
    @DisplayName("矩阵：敏感动作在 D1 就已经 fail-closed，不用等 D2")
    void sensitiveFailsClosedInD1() {
        assertTrue(DegradeMatrix.verdict(RiskAction.SENSITIVE, DegradeState.D1).failClosed());
        assertTrue(DegradeMatrix.verdict(RiskAction.SENSITIVE, DegradeState.D2).failClosed());
        assertTrue(DegradeMatrix.verdict(RiskAction.WRITE, DegradeState.D1).failClosed());
    }

    @Test
    @DisplayName("矩阵：入口类在 D2 仍放行，但强制 MFA（否则打挂风控就能让全平台下线）")
    void entryAllowedInD2WithMfa() {
        DegradeMatrix.Verdict v = DegradeMatrix.verdict(RiskAction.ENTRY, DegradeState.D2);
        assertFalse(v.failClosed());
        assertTrue(v.forceMfa());
        assertTrue(v.needAudit());
    }

    @Test
    @DisplayName("矩阵：只读类降级期放行（7×24 场景可用性优先）")
    void readAllowedWhileDegraded() {
        assertFalse(DegradeMatrix.verdict(RiskAction.READ, DegradeState.D2).failClosed());
    }

    @Test
    @DisplayName("动作分类保守：识别不出的动作按写类处理（宁可拒，不可误放）")
    void unknownActionTreatedAsWrite() {
        assertEquals(RiskAction.WRITE, RiskAction.classify("org:updateRole"));
        assertEquals(RiskAction.SENSITIVE, RiskAction.classify("video:export"));
        assertEquals(RiskAction.READ, RiskAction.classify("video:play"));
        assertEquals(RiskAction.ENTRY, RiskAction.classify("auth.login"));
        assertEquals(RiskAction.WRITE, RiskAction.classify("org:update"));
    }

    @Test
    @DisplayName("状态机：持续不健康才进 D1，一次抖动不切换")
    void enterD1RequiresHold() {
        DegradeStateMachine m = new DegradeStateMachine(FAST);
        long t = 1000;
        assertEquals(DegradeState.NORMAL, m.onSignal(true, 0.5, 500, t));
        assertEquals(DegradeState.NORMAL, m.onSignal(true, 0.5, 500, t + 5), "未达持续时长");
        assertEquals(DegradeState.D1, m.onSignal(true, 0.5, 500, t + 20));
    }

    @Test
    @DisplayName("状态机：决策服务不可用直接 D2，并且能恢复回 D1 → NORMAL")
    void d2AndRecovery() {
        DegradeStateMachine m = new DegradeStateMachine(FAST);
        assertEquals(DegradeState.D2, m.onSignal(false, 0, 0, 1000));
        assertEquals(DegradeState.D2, m.onSignal(true, 0, 0, 1010), "恢复需持续 20ms");
        assertEquals(DegradeState.D1, m.onSignal(true, 0, 0, 1030));
        assertEquals(DegradeState.NORMAL, m.onSignal(true, 0, 0, 1060));
    }

    @Test
    @DisplayName("D2 超硬上限会被标记，用于升级决策（不是无限期放行）")
    void d2HardCapEscalates() {
        DegradeStateMachine m = new DegradeStateMachine(FAST);
        long t = 1000;
        m.onSignal(false, 0, 0, t);
        assertFalse(m.hardCapEscalated());
        m.onSignal(false, 0, 0, t + 300);
        assertTrue(m.hardCapEscalated());
        assertTrue(m.verdictFor("video:play", t + 300).needAudit());
    }

    @Test
    @DisplayName("演练开关：三态可手动切换（降级路径必须被真实执行过）")
    void canForceStateForDrill() {
        DegradeStateMachine m = new DegradeStateMachine(DegradeStateMachine.Policy.standard());
        m.force(DegradeState.D2, 1000);
        assertEquals(DegradeState.D2, m.state());
    }
}
