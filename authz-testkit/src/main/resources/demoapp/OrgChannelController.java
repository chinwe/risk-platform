package demo.web;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * ❌ 缺陷样例：存在但无权返回 403，不存在返回 404。
 * 单看"有没有返回 200"完全查不出来 —— 两个响应都是拒绝，
 * 但攻击者可以据此把组织 ID 枚举一遍。
 */
@RestController
@RequestMapping("/api/orgs")
public class OrgChannelController {

    @GetMapping("/{orgId}/channels")
    public Object channels(@PathVariable String orgId) {
        return null;
    }
}
