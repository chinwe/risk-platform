package demo.web;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/** ✅ 正确样例：路径里的租户必须与会话租户一致，否则与"不存在"返回同一个 404。 */
@RestController
@RequestMapping("/api/tenants/{tenantId}/cameras")
public class TenantCameraController {

    @GetMapping("/{cameraId}")
    public Object detail(@PathVariable String tenantId, @PathVariable String cameraId) {
        return null;
    }
}
