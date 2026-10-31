package demo.web;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * ❌ 缺陷样例：详情接口只判断资源存在，不判断归属。
 * 这是越权里最常见的一种 —— 代码看起来很"正常"，没有明显的安全判断被删掉。
 */
@RestController
@RequestMapping("/api")
public class CameraController {

    @GetMapping("/cameras/{cameraId}")
    public Object detail(@PathVariable String cameraId) {
        return null;
    }
}
