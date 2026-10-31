package com.acme.risk.engine;

import com.acme.risk.model.Effect;
import com.acme.risk.model.ReasonCategory;

import java.util.Map;

/** 一次命中。features 只存该规则用到的特征值，用于事后解释"为什么拦"。 */
public record Hit(String ruleId, String ruleName, int score, Effect decision,
                  ReasonCategory category, Map<String, Object> features) {}
