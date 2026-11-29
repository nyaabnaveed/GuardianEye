package com.guardianeye.ui;

import javafx.animation.Interpolator;
import javafx.animation.KeyFrame;
import javafx.animation.KeyValue;
import javafx.animation.Timeline;
import javafx.beans.property.DoubleProperty;
import javafx.beans.property.SimpleDoubleProperty;
import javafx.geometry.Pos;
import javafx.scene.layout.Region;
import javafx.scene.layout.StackPane;
import javafx.util.Duration;

/** A thin horizontal progress bar whose fill animates to a new value and takes its colour from a style class. */
public final class MeterBar extends StackPane {

    private final Region fill = new Region();
    private final DoubleProperty value = new SimpleDoubleProperty(0);
    private Timeline animation;
    private String levelClass;

    public MeterBar() {
        getStyleClass().add("meter-bar");
        setAlignment(Pos.CENTER_LEFT);
        fill.getStyleClass().add("meter-fill");
        fill.setMinWidth(0);
        fill.setMaxWidth(Region.USE_PREF_SIZE);
        fill.prefWidthProperty().bind(widthProperty().multiply(value));
        getChildren().add(fill);
    }

    /**
     * @param fraction  0..1
     * @param styleClass colour class applied to the fill, e.g. {@code risk-high}
     */
    public void show(double fraction, String styleClass) {
        if (levelClass != null) {
            fill.getStyleClass().remove(levelClass);
        }
        levelClass = styleClass;
        fill.getStyleClass().add(styleClass);
        double target = Math.max(0, Math.min(1, fraction));
        if (animation != null) {
            animation.stop();
        }
        value.set(0);
        animation = new Timeline(new KeyFrame(Duration.millis(450),
                new KeyValue(value, target, Interpolator.EASE_OUT)));
        animation.play();
    }

    public void reset() {
        if (animation != null) {
            animation.stop();
        }
        value.set(0);
    }
}
