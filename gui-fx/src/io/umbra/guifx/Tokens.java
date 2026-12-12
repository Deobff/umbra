package io.umbra.guifx;

import javafx.scene.paint.Color;

final class Tokens {

    static final Color CANVAS = Color.web("#f4f4f1");

    static final Color PANEL = Color.web("#ffffff");

    static final Color RAISED = Color.web("#f7f7f5");

    static final Color HOVER = Color.web("#efefec");

    static final Color STROKE = Color.web("#efefec");

    static final Color STROKE_STRONG = Color.web("#ddddda");

    static final Color TEXT = Color.web("#111111");

    static final Color TEXT_2 = Color.web("#555555");

    static final Color TEXT_3 = Color.web("#8a8a86");

    static final Color ACCENT = Color.web("#e30613");

    static final Color ACCENT_HI = Color.web("#c00510");

    static final Color ACCENT_LO = Color.web("#a8040e");

    static final Color OK = Color.web("#2f6f4f");

    static final Color WARN = Color.web("#b26b00");

    static final Color DANGER = Color.web("#e30613");

    static final double RADIUS_CONTROL = 2;

    static final double RADIUS_CARD = 2;

    static final double GUTTER = 16;

    static final double PAGE = 24;

    static final double RAIL_WIDTH = 280;

    private Tokens() {
    }

    static Color stateColor(String kind) {
        if ("busy".equals(kind)) {
            return ACCENT;
        }
        if ("ok".equals(kind)) {
            return OK;
        }
        if ("err".equals(kind)) {
            return DANGER;
        }
        return TEXT_3;
    }
}
