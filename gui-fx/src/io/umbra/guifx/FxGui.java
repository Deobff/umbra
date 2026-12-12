package io.umbra.guifx;

import javafx.application.Application;
import javafx.application.Platform;
import javafx.scene.Parent;
import javafx.scene.Scene;
import javafx.scene.paint.Color;
import javafx.scene.image.PixelReader;
import javafx.scene.image.WritableImage;
import javafx.stage.Stage;

import javax.imageio.ImageIO;
import java.io.File;

public final class FxGui extends Application {

    static final String VERSION = "3.4.2";

    private static String jarArgument;

    public static void main(String[] args) {
        for (int i = 0; i < args.length - 1; i++) {
            if ("--jar".equals(args[i])) {
                jarArgument = args[i + 1];
            }
        }
        launch(args);
    }

    @Override
    public void start(Stage stage) {
        ConsoleModel model = new ConsoleModel();
        if (jarArgument != null && !jarArgument.isEmpty()) {
            model.jarPath = jarArgument;
        }
        stage.initStyle(javafx.stage.StageStyle.TRANSPARENT);
        ConsoleShell shell = new ConsoleShell(stage, model);
        shell.setOnAbout(new Runnable() {
            @Override
            public void run() {
                AboutDialog.show(stage, model.jarPath);
            }
        });
        Parent root = shell.build();

        Scene scene = new Scene(root, 1180, 780, Color.TRANSPARENT);
        java.net.URL sheet = FxGui.class.getResource("umbra-fx.css");
        if (sheet != null) {
            scene.getStylesheets().add(sheet.toExternalForm());
        } else {
            System.out.println("stylesheet umbra-fx.css is missing from the jar");
        }

        stage.setScene(scene);
        stage.setTitle("Umbra " + VERSION);
        stage.setMinWidth(1000);
        stage.setMinHeight(640);
        stage.show();

        boolean stillFrame = System.getProperty("umbra.fx.shot") != null;
        if (!stillFrame) {
            Motion.entrance(root);
        }

        javafx.application.Platform.runLater(new Runnable() {
            @Override
            public void run() {
                shell.settleLayout();
            }
        });

        shell.prefill(System.getProperty("umbra.fx.input"),
                System.getProperty("umbra.fx.output"),
                System.getProperty("umbra.fx.preset"));
        shell.log("engine jar: " + new File(model.jarPath).getAbsolutePath());
        shell.log("pick a group on the left, then press Protect");
        final String dumpLog = System.getProperty("umbra.fx.dump-log");
        final boolean exitWhenDone = System.getProperty("umbra.fx.exitWhenDone") != null;
        if (dumpLog != null || exitWhenDone) {
            shell.setOnDone(new Runnable() {
                @Override
                public void run() {

                    if (dumpLog != null) {
                        try {
                            java.nio.file.Files.write(java.nio.file.Paths.get(dumpLog),
                                    shell.logText().getBytes(java.nio.charset.StandardCharsets.UTF_8));
                            System.out.println("log written: " + dumpLog);
                        } catch (Exception failure) {
                            System.out.println("log dump failed: " + failure);
                        }
                    }
                    if (exitWhenDone) {
                        Platform.exit();
                    }
                }
            });
        }
        String shot = System.getProperty("umbra.fx.shot");
        if (shot != null) {

            javafx.animation.PauseTransition settle =
                    new javafx.animation.PauseTransition(javafx.util.Duration.millis(320));
            settle.setOnFinished(event -> writeShot(scene, shot));
            settle.play();
        }
        if (System.getProperty("umbra.fx.autoprotect") != null) {
            Platform.runLater(new Runnable() {
                @Override
                public void run() {
                    shell.protect();
                }
            });
        }

        String aboutShot = System.getProperty("umbra.fx.about-shot");
        if (aboutShot != null) {
            javafx.animation.PauseTransition settle =
                    new javafx.animation.PauseTransition(javafx.util.Duration.millis(200));
            settle.setOnFinished(event -> {
                javafx.scene.Parent about = AboutDialog.build(model.jarPath);
                Scene aboutScene = new Scene(about);
                aboutScene.setFill(Tokens.PANEL);
                java.net.URL aboutSheet = FxGui.class.getResource("umbra-fx.css");
                if (aboutSheet != null) {
                    aboutScene.getStylesheets().add(aboutSheet.toExternalForm());
                }
                writeShot(aboutScene, aboutShot);
            });
            settle.play();
        }
        if (System.getProperty("umbra.fx.selfcheck") != null) {
            javafx.animation.PauseTransition settle =
                    new javafx.animation.PauseTransition(javafx.util.Duration.millis(320));
            settle.setOnFinished(event -> {
                java.util.List<String> failures = shell.selfCheck();
                for (String failure : failures) {
                    System.out.println("selfcheck: FAIL " + failure);
                }
                System.out.println("selfcheck: " + (failures.isEmpty() ? "PASS" : "FAILED")
                        + " (" + failures.size() + " failures)");
                Platform.exit();
                if (!failures.isEmpty()) {
                    System.exit(1);
                }
            });
            settle.play();
        }

        String band = System.getProperty("umbra.fx.dump-band");
        if (band != null) {
            javafx.animation.PauseTransition settle =
                    new javafx.animation.PauseTransition(javafx.util.Duration.millis(320));
            settle.setOnFinished(event -> {
                StringBuilder text = new StringBuilder();
                for (String line : shell.nodesInBand(430, 470)) {
                    text.append(line).append(System.lineSeparator());
                }
                try {
                    java.nio.file.Files.write(java.nio.file.Paths.get(band),
                            text.toString().getBytes(java.nio.charset.StandardCharsets.UTF_8));
                    System.out.println("band written: " + band);
                } catch (Exception failure) {
                    System.out.println("band write failed: " + failure);
                }
                Platform.exit();
            });
            settle.play();
        }

        String geometry = System.getProperty("umbra.fx.dump-geometry");
        if (geometry != null) {
            javafx.animation.PauseTransition settle =
                    new javafx.animation.PauseTransition(javafx.util.Duration.millis(320));
            settle.setOnFinished(event -> {
                StringBuilder text = new StringBuilder();
                for (String line : shell.sliderGeometry()) {
                    text.append(line).append(System.lineSeparator());
                }
                try {
                    java.nio.file.Files.write(java.nio.file.Paths.get(geometry),
                            text.toString().getBytes(java.nio.charset.StandardCharsets.UTF_8));
                    System.out.println("geometry written: " + geometry);
                } catch (Exception failure) {
                    System.out.println("geometry write failed: " + failure);
                }
                Platform.exit();
            });
            settle.play();
        }

        String dumpCommand = System.getProperty("umbra.fx.dump-command");
        if (dumpCommand != null) {
            try {
                java.nio.file.Files.write(java.nio.file.Paths.get(dumpCommand),
                        shell.commandPreview().getBytes(java.nio.charset.StandardCharsets.UTF_8));
                System.out.println("command written: " + dumpCommand);
            } catch (Exception failure) {
                System.out.println("command dump failed: " + failure);
            }
        }

        String audit = System.getProperty("umbra.fx.audit-options");
        if (audit != null) {
            javafx.animation.PauseTransition settle =
                    new javafx.animation.PauseTransition(javafx.util.Duration.millis(200));
            settle.setOnFinished(event -> {
                java.util.List<String> problems = new java.util.ArrayList<String>();
                problems.addAll(shell.auditOptions());
                String geometryDump = System.getProperty("umbra.fx.dump-geometry");
                if (geometryDump != null) {

                    StringBuilder geo = new StringBuilder();
                    for (String line : shell.sliderGeometry()) {
                        geo.append(line).append(System.lineSeparator());
                    }
                    try {
                        java.nio.file.Files.write(java.nio.file.Paths.get(geometryDump),
                                geo.toString().getBytes(java.nio.charset.StandardCharsets.UTF_8));
                        System.out.println("geometry written: " + geometryDump);
                    } catch (Exception failure) {
                        System.out.println("geometry write failed: " + failure);
                    }
                }
                StringBuilder text = new StringBuilder();
                int notes = 0;
                int issues = 0;
                for (String problem : problems) {
                    text.append(problem).append(System.lineSeparator());
                    if (problem.startsWith("note: ")) {
                        notes++;
                    } else {
                        issues++;
                    }
                }
                text.append("audit: ").append(issues == 0 ? "CLEAN" : issues + " issue(s)")
                        .append(", ").append(notes).append(" note(s)")
                        .append(System.lineSeparator());
                try {
                    java.nio.file.Files.write(java.nio.file.Paths.get(audit),
                            text.toString().getBytes(java.nio.charset.StandardCharsets.UTF_8));
                } catch (Exception failure) {
                    System.out.println("audit write failed: " + failure);
                }
                System.out.print(text);
                Platform.exit();
            });
            settle.play();
        }
    }

    private static void writeShot(Scene scene, String path) {
        try {
            WritableImage image = scene.snapshot(null);
            int width = (int) image.getWidth();
            int height = (int) image.getHeight();
            java.awt.image.BufferedImage buffered = new java.awt.image.BufferedImage(
                    width, height, java.awt.image.BufferedImage.TYPE_INT_RGB);
            PixelReader reader = image.getPixelReader();
            for (int y = 0; y < height; y++) {
                for (int x = 0; x < width; x++) {
                    buffered.setRGB(x, y, reader.getArgb(x, y));
                }
            }
            ImageIO.write(buffered, "png", new File(path));
            System.out.println("shot written: " + new File(path).getAbsolutePath());
        } catch (Exception failure) {
            System.out.println("shot failed: " + failure);
        }
        Platform.exit();
    }
}
