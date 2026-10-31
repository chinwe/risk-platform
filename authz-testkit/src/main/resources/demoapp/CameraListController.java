package demo.web;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * ❌ 缺陷样例：列表接口不做授权范围下推，把全租户数据一起返回。
 * 这类越权最隐蔽：详情页点进去会被拦，列表页却把别人的数据都带出来了，
 * 只是前端不展示 —— 抓包就能看到。
 */
@RestController
public class CameraListController {

    @GetMapping("/api/cameras")
    public Object list() {
        return null;
    }
}
