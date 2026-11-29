package com.guardianeye;

import com.guardianeye.controller.MainController;
import javafx.application.Application;
import javafx.fxml.FXMLLoader;
import javafx.geometry.Rectangle2D;
import javafx.scene.Parent;
import javafx.scene.Scene;
import javafx.scene.paint.Color;
import javafx.stage.Screen;
import javafx.stage.Stage;

/** Application entry point: creates the window and hands control to {@link MainController}. */
public class App extends Application {

    // Preferred window size; shrunk automatically on smaller screens.
    private static final double PREF_WIDTH = 1280;
    private static final double PREF_HEIGHT = 780;
    private static final double MIN_WIDTH = 950;
    private static final double MIN_HEIGHT = 550;

    @Override
    public void start(Stage stage) throws Exception {

        FXMLLoader loader = new FXMLLoader(
            getClass().getResource("/com/guardianeye/MainView.fxml")
        );

        Parent root = loader.load();
        MainController controller = loader.getController();

        Scene scene = new Scene(root);
        // Avoids a white flash while the window is being resized.
        scene.setFill(Color.web("#0B0618"));

        stage.setTitle("GuardianEye");
        stage.setScene(scene);

        fitStageToScreen(stage);
        controller.attachToStage(stage);

        stage.show();

        // Keep keyboard focus on the page itself so no button shows a focus ring on launch.
        root.requestFocus();
    }

    /** Sizes and positions the window so it always opens fully inside the usable screen area. */
    private void fitStageToScreen(Stage stage) {
        Rectangle2D area = Screen.getPrimary().getVisualBounds();

        double width = Math.min(PREF_WIDTH, area.getWidth() * 0.94);
        double height = Math.min(PREF_HEIGHT, area.getHeight() * 0.92);

        stage.setMinWidth(Math.min(MIN_WIDTH, width));
        stage.setMinHeight(Math.min(MIN_HEIGHT, height));
        stage.setWidth(width);
        stage.setHeight(height);

        stage.setX(area.getMinX() + (area.getWidth() - width) / 2);
        stage.setY(area.getMinY() + (area.getHeight() - height) / 2);
    }

    public static void main(String[] args) {
        launch(args);
    }
}
