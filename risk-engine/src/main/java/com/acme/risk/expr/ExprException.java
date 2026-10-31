package com.acme.risk.expr;

/**
 * 表达式层异常，带稳定错误码，便于断言与告警分组。
 * <p>错误码不对外暴露（对外只有 5 个 reasonCategory），只在服务端日志与测试里用。
 */
public class ExprException extends RuntimeException {

    private final String code;

    public ExprException(String code, String message) {
        super(message);
        this.code = code;
    }

    public ExprException(String code, String message, Throwable cause) {
        super(message, cause);
        this.code = code;
    }

    public String code() {
        return code;
    }

    @Override
    public String toString() {
        return code + ": " + getMessage();
    }
}
