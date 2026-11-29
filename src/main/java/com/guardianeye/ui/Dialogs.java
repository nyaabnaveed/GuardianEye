package com.guardianeye.ui;

import java.util.Optional;
import javafx.scene.control.Alert;
import javafx.scene.control.Button;
import javafx.scene.control.ButtonBar;
import javafx.scene.control.ButtonType;
import javafx.scene.control.Label;
import javafx.scene.layout.Region;
import javafx.stage.Window;

/** Dialogs that share the application's look. */
public final class Dialogs {

    private static final String STYLESHEET =
            Dialogs.class.getResource("/com/guardianeye/styles.css").toExternalForm();

    private Dialogs() {
    }

    private static Alert base(Alert.AlertType type, Window owner, String title, String message) {
        Alert alert = new Alert(type);
        if (owner != null) {
            alert.initOwner(owner);
        }
        alert.setTitle(title);
        alert.setHeaderText(null);
        alert.setGraphic(null);
        // An explicit wrapping label (instead of contentText) so long messages are never cut off.
        Label text = new Label(message);
        text.setWrapText(true);
        text.setPrefWidth(460);
        text.setMinHeight(Region.USE_PREF_SIZE);
        text.getStyleClass().add("dialog-text");
        alert.getDialogPane().setContent(text);
        alert.getDialogPane().getStylesheets().add(STYLESHEET);
        alert.getDialogPane().getStyleClass().add("guardian-dialog");
        alert.getDialogPane().setMinHeight(Region.USE_PREF_SIZE);
        return alert;
    }

    public static void info(Window owner, String title, String message) {
        base(Alert.AlertType.INFORMATION, owner, title, message).showAndWait();
    }

    public static void error(Window owner, String title, String message) {
        base(Alert.AlertType.ERROR, owner, title, message).showAndWait();
    }

    /**
     * Asks a yes/no question. The cancel button is the default one, so pressing Enter never confirms
     * a risky action by accident.
     *
     * @return true only when the user explicitly picked the confirm button
     */
    public static boolean confirm(Window owner, String title, String message, String confirmText, String cancelText) {
        ButtonType yes = new ButtonType(confirmText, ButtonBar.ButtonData.OK_DONE);
        ButtonType no = new ButtonType(cancelText, ButtonBar.ButtonData.CANCEL_CLOSE);
        Alert alert = base(Alert.AlertType.CONFIRMATION, owner, title, message);
        alert.getButtonTypes().setAll(yes, no);
        ((Button) alert.getDialogPane().lookupButton(yes)).setDefaultButton(false);
        ((Button) alert.getDialogPane().lookupButton(no)).setDefaultButton(true);
        Optional<ButtonType> result = alert.showAndWait();
        return result.isPresent() && result.get() == yes;
    }
}
