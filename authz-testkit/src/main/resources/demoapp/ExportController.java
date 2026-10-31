package demo.web;

import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/** ✅ 正确样例：导出类接口在越权场景一律拒绝（放大型操作没有"先放后审"的余地）。 */
@RestController
@RequestMapping("/api/video")
public class ExportController {

    @PostMapping("/export")
    public Object export() {
        return null;
    }
}
