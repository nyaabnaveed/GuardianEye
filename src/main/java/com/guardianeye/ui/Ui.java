package com.guardianeye.ui;

import javafx.scene.Node;
import javafx.scene.control.Label;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.scene.layout.VBox;
import javafx.scene.shape.Circle;

/** Small helpers shared by the controllers. */
public final class Ui {

    private Ui() {
    }

    /** Shows or hides a node and stops it from taking space while hidden. */
    public static void setShown(Node node, boolean shown) {
        node.setVisible(shown);
        node.setManaged(shown);
    }

    /** A wrapping label with the given style classes. */
    public static Label label(String text, String... styleClasses) {
        Label l = new Label(text);
        l.setWrapText(true);
        l.setMaxWidth(Double.MAX_VALUE);
        l.getStyleClass().addAll(styleClasses);
        return l;
    }

    /** A coloured dot, used as list bullet or severity marker. */
    public static Circle dot(double radius, String... styleClasses) {
        Circle c = new Circle(radius);
        c.getStyleClass().addAll(styleClasses);
        return c;
    }

    /** Row with a leading marker and a text column that grows to fill the width. */
    public static HBox markerRow(Node marker, Node... content) {
        VBox text = new VBox(2, content);
        text.setMaxWidth(Double.MAX_VALUE);
        HBox.setHgrow(text, Priority.ALWAYS);
        HBox row = new HBox(12, marker, text);
        row.setAlignment(javafx.geometry.Pos.TOP_LEFT);
        return row;
    }

    /** Flexible spacer for HBox rows. */
    public static Region spacer() {
        Region r = new Region();
        HBox.setHgrow(r, Priority.ALWAYS);
        return r;
    }
}
