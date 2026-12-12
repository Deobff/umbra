package io.umbra.guifx;

import javafx.geometry.Pos;
import javafx.scene.control.ContextMenu;
import javafx.scene.control.Label;
import javafx.scene.control.MenuItem;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.stage.Stage;

final class TitleBar extends HBox {

    private final Stage stage;
    private final Region statusDot = new Region();
    private final Label status = new Label("ready");
    private Runnable onAbout;
    private double dragX;
    private double dragY;

    void setOnAbout(Runnable onAbout) {
        this.onAbout = onAbout;
    }

    TitleBar(Stage stage, String version) {
        this.stage = stage;
        getStyleClass().add("ux-titlebar");
        setAlignment(Pos.CENTER_LEFT);
        setSpacing(10);

        Label name = new Label("UMBRA");
        name.getStyleClass().add("ux-brand");
        Region spacer = new Region();
        HBox.setHgrow(spacer, Priority.ALWAYS);

        
        status.getStyleClass().add("ux-status");
        statusDot.getStyleClass().addAll("ux-dot", "ux-dot-idle");

        ContextMenu menu = new ContextMenu();
        MenuItem about = new MenuItem("About Umbra");
        about.setOnAction(event -> {
            if (onAbout != null) onAbout.run();
        });
        MenuItem minimize = new MenuItem("Minimize");
        minimize.setOnAction(event -> stage.setIconified(true));
        MenuItem maximize = new MenuItem("Maximize / Restore");
        maximize.setOnAction(event -> toggleMaximize());
        MenuItem close = new MenuItem("Close");
        close.setOnAction(event -> stage.close());
        menu.getItems().addAll(about, minimize, maximize, close);
        setOnContextMenuRequested(event -> menu.show(this, event.getScreenX(), event.getScreenY()));

        Label minButton = windowButton("—", "ux-winbtn-min");
        minButton.setOnMouseClicked(event -> stage.setIconified(true));
        Label closeButton = windowButton("×", "ux-winbtn-close");
        closeButton.setOnMouseClicked(event -> stage.close());
        getChildren().addAll(name, spacer, minButton, closeButton);

        setOnMousePressed(event -> {
            dragX = event.getScreenX() - stage.getX();
            dragY = event.getScreenY() - stage.getY();
        });
        setOnMouseDragged(event -> {
            if (stage.isMaximized()) return;
            stage.setX(event.getScreenX() - dragX);
            stage.setY(event.getScreenY() - dragY);
        });
        setOnMouseClicked(event -> {
            if (event.getClickCount() == 2) toggleMaximize();
        });
    }

    private static Label windowButton(String glyph, String extraClass) {
        Label button = new Label(glyph);
        button.getStyleClass().addAll("ux-winbtn", extraClass);
        return button;
    }

    private void toggleMaximize() {
        stage.setMaximized(!stage.isMaximized());
    }

    void setStatus(String text, String kind) {
        status.setText(text);
        statusDot.getStyleClass().setAll("ux-dot", "ux-dot-" + kind);
    }

    Region dot() {
        return statusDot;
    }

    double statusTextWidth() {
        return status.getWidth();
    }

    double statusPrefWidth() {
        return status.prefWidth(-1);
    }
}
