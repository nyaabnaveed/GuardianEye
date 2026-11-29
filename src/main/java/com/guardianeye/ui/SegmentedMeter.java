package com.guardianeye.ui;

import javafx.geometry.Pos;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;

/** A row of equal segments of which the first N are filled, used for the five password strength levels. */
public final class SegmentedMeter extends HBox {

    private static final int SEGMENTS = 5;
    private final Region[] segments = new Region[SEGMENTS];

    public SegmentedMeter() {
        super(6);
        setAlignment(Pos.CENTER_LEFT);
        for (int i = 0; i < SEGMENTS; i++) {
            Region r = new Region();
            r.getStyleClass().add("meter-seg");
            r.setMaxWidth(Double.MAX_VALUE);
            HBox.setHgrow(r, Priority.ALWAYS);
            segments[i] = r;
            getChildren().add(r);
        }
    }

    /**
     * @param filled     number of segments to light up (0..5)
     * @param styleClass colour class for the lit segments, e.g. {@code level-2}
     */
    public void show(int filled, String styleClass) {
        for (int i = 0; i < SEGMENTS; i++) {
            segments[i].getStyleClass().removeIf(c -> c.startsWith("level-"));
            if (i < filled) {
                segments[i].getStyleClass().add(styleClass);
            }
        }
    }

    public void reset() {
        show(0, "level-0");
    }
}
