package com.acme.testkit.demo;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

/** 把内置的演示工程（乱写的 Spring 控制器）解压到临时目录，供扫描器读。 */
public final class DemoAssets {

    private static final List<String> FILES = List.of(
            "CameraController.java",
            "TenantCameraController.java",
            "OrgChannelController.java",
            "CameraListController.java",
            "ExportController.java");

    private DemoAssets() {}

    public static Path extractTo(Path targetDir) throws IOException {
        Files.createDirectories(targetDir);
        for (String f : FILES) {
            try (InputStream in = DemoAssets.class.getResourceAsStream("/demoapp/" + f)) {
                if (in == null) {
                    throw new IOException("demo asset missing: " + f);
                }
                Files.writeString(targetDir.resolve(f),
                        new String(in.readAllBytes(), StandardCharsets.UTF_8), StandardCharsets.UTF_8);
            }
        }
        return targetDir;
    }
}
