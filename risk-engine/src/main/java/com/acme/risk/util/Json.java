package com.acme.risk.util;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;

/** 统一 JSON 输出。不引入 Jackson：骨架阶段只依赖必要的东西。 */
public final class Json {

    private static final Gson GSON = new GsonBuilder().disableHtmlEscaping().create();

    private Json() {}

    public static String write(Object o) {
        return GSON.toJson(o);
    }
}
