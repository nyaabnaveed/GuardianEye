package com.guardianeye.controller;

import com.guardianeye.password.PasswordAnalysis;
import com.guardianeye.password.PasswordAnalyzer;
import com.guardianeye.password.PasswordCheck;
import com.guardianeye.password.StrengthLevel;
import com.guardianeye.ui.SegmentedMeter;
import com.guardianeye.ui.Ui;
import javafx.fxml.FXML;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.PasswordField;
import javafx.scene.control.TextField;
import javafx.scene.layout.VBox;

/**
 * Controller for the Password Security screen.
 *
 * <p>The password is read from the field only when the user analyses it, is never stored in a
 * field of this class, and is never logged or printed.</p>
 */
public final class PasswordController {

    @FXML private PasswordField passwordInput;
    @FXML private TextField passwordVisible;
    @FXML private Button toggleVisibilityButton;
    @FXML private Label inputError;
    @FXML private VBox resultPanel;
    @FXML private Label levelLabel;
    @FXML private Label scoreLabel;
    @FXML private Label summaryLabel;
    @FXML private SegmentedMeter meter;
    @FXML private VBox checksBox;
    @FXML private VBox tipsBox;

    private final PasswordAnalyzer analyzer = new PasswordAnalyzer();

    @FXML
    private void initialize() {
        // One text model, two views: the masked field and a plain field for "Show".
        passwordVisible.textProperty().bindBidirectional(passwordInput.textProperty());
        setRevealed(false);
        Ui.setShown(inputError, false);
        Ui.setShown(resultPanel, false);
        passwordInput.textProperty().addListener((obs, old, now) -> Ui.setShown(inputError, false));
        meter.reset();
    }

    @FXML
    private void onAnalyze() {
        String password = passwordInput.getText();
        PasswordAnalysis analysis;
        try {
            analysis = analyzer.analyze(password);
        } catch (IllegalArgumentException e) {
            showError(e.getMessage());
            Ui.setShown(resultPanel, false);
            return;
        }
        render(analysis);
    }

    @FXML
    private void onClear() {
        passwordInput.clear();
        setRevealed(false);
        Ui.setShown(inputError, false);
        Ui.setShown(resultPanel, false);
        meter.reset();
        passwordInput.requestFocus();
    }

    @FXML
    private void onToggleVisibility() {
        setRevealed(!passwordVisible.isVisible());
    }

    // ------------------------------------------------------------------ rendering

    private void setRevealed(boolean revealed) {
        Ui.setShown(passwordVisible, revealed);
        Ui.setShown(passwordInput, !revealed);
        toggleVisibilityButton.setText(revealed ? "Hide" : "Show");
        toggleVisibilityButton.setAccessibleText(revealed ? "Hide password" : "Show password");
        (revealed ? passwordVisible : passwordInput).requestFocus();
    }

    private void showError(String message) {
        inputError.setText(message);
        Ui.setShown(inputError, true);
    }

    private void render(PasswordAnalysis a) {
        StrengthLevel level = a.level();
        String levelClass = "level-" + (level.ordinal() + 1);

        levelLabel.setText(level.label());
        levelLabel.getStyleClass().removeIf(c -> c.startsWith("level-text-"));
        levelLabel.getStyleClass().add("level-text-" + (level.ordinal() + 1));
        scoreLabel.setText("Score " + a.score() + " / 100");
        meter.show(level.ordinal() + 1, levelClass);
        meter.setAccessibleText("Password strength: " + level.label());

        summaryLabel.setText(String.format(
                "%d characters · about %d bits of entropy · estimated time to crack offline: %s "
                        + "(a rough estimate that assumes a fast attack on a weakly protected password).",
                a.length(), Math.round(a.entropyBits()), a.crackEstimate()));

        checksBox.getChildren().clear();
        for (PasswordCheck c : a.checks()) {
            Label icon = Ui.label(c.passed() ? "✓" : "✗", "check-icon", c.passed() ? "check-pass" : "check-fail");
            icon.setMinWidth(18);
            Label text = Ui.label(c.label(), "check-text");
            if (c.detail().isEmpty() || c.passed()) {
                checksBox.getChildren().add(Ui.markerRow(icon, text));
            } else {
                checksBox.getChildren().add(Ui.markerRow(icon, text, Ui.label(c.detail(), "check-detail")));
            }
        }

        tipsBox.getChildren().clear();
        for (String tip : a.suggestions()) {
            tipsBox.getChildren().add(Ui.markerRow(Ui.dot(3, "tip-dot"), Ui.label(tip, "tip-text")));
        }
        Ui.setShown(resultPanel, true);
    }
}
