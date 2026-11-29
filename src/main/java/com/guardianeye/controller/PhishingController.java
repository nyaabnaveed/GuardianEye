package com.guardianeye.controller;

import com.guardianeye.phishing.Indicator;
import com.guardianeye.phishing.RiskLevel;
import com.guardianeye.phishing.UrlAnalysis;
import com.guardianeye.phishing.UrlAnalyzer;
import com.guardianeye.ui.MeterBar;
import com.guardianeye.ui.Ui;
import javafx.fxml.FXML;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.TextField;
import javafx.scene.input.Clipboard;
import javafx.scene.input.ClipboardContent;
import javafx.scene.layout.HBox;
import javafx.scene.layout.VBox;

/**
 * Controller for the Phishing Protection screen.
 *
 * <p>The submitted text is analysed purely as text. Nothing here opens the link, contacts the
 * website or launches a browser; the URL is only ever shown in a label.</p>
 */
public final class PhishingController {

    @FXML private TextField urlInput;
    @FXML private Label inputError;
    @FXML private VBox resultPanel;
    @FXML private Label riskLabel;
    @FXML private Label scoreLabel;
    @FXML private MeterBar meter;
    @FXML private Label summaryLabel;
    @FXML private Label urlValue;
    @FXML private Label hostValue;
    @FXML private Label domainValue;
    @FXML private VBox indicatorsBox;
    @FXML private Button copyButton;
    @FXML private Label copyStatus;

    private final UrlAnalyzer analyzer = new UrlAnalyzer();
    private String analyzedUrl = "";

    @FXML
    private void initialize() {
        Ui.setShown(inputError, false);
        Ui.setShown(resultPanel, false);
        Ui.setShown(copyStatus, false);
        urlInput.textProperty().addListener((obs, old, now) -> Ui.setShown(inputError, false));
    }

    @FXML
    private void onAnalyze() {
        UrlAnalysis a = analyzer.analyze(urlInput.getText());
        if (!a.valid()) {
            inputError.setText(a.problem());
            Ui.setShown(inputError, true);
            Ui.setShown(resultPanel, false);
            return;
        }
        render(a);
    }

    @FXML
    private void onClear() {
        urlInput.clear();
        analyzedUrl = "";
        Ui.setShown(inputError, false);
        Ui.setShown(resultPanel, false);
        Ui.setShown(copyStatus, false);
        meter.reset();
        urlInput.requestFocus();
    }

    /** Copies a defanged version (hxxps://example[.]com) so the link cannot be clicked by accident. */
    @FXML
    private void onCopySafe() {
        if (analyzedUrl.isEmpty()) {
            return;
        }
        ClipboardContent content = new ClipboardContent();
        content.putString(UrlAnalyzer.defang(analyzedUrl));
        Clipboard.getSystemClipboard().setContent(content);
        copyStatus.setText("Copied a defanged version of the link.");
        Ui.setShown(copyStatus, true);
    }

    // ------------------------------------------------------------------ rendering

    private void render(UrlAnalysis a) {
        analyzedUrl = a.analyzedUrl();
        RiskLevel risk = a.risk();
        String riskClass = "risk-" + risk.name().toLowerCase(java.util.Locale.ROOT);

        riskLabel.setText(risk.label());
        riskLabel.getStyleClass().removeIf(c -> c.startsWith("risk-"));
        riskLabel.getStyleClass().add(riskClass);
        scoreLabel.setText("Risk score " + a.score() + " / 100");
        meter.show(Math.max(0.04, a.score() / 100.0), riskClass);
        meter.setAccessibleText("Risk level: " + risk.label());

        long warnings = a.indicators().stream().filter(i -> i.points() > 0).count();
        summaryLabel.setText(switch (risk) {
            case LOW -> warnings == 0
                    ? "No warning signs were found in the address itself."
                    : "Only minor warning signs were found (" + warnings + ").";
            case MEDIUM -> warnings + " warning sign" + (warnings == 1 ? "" : "s")
                    + " found. Be careful and do not enter passwords or payment details unless you are sure.";
            case HIGH -> warnings + " warning sign" + (warnings == 1 ? "" : "s")
                    + " found. Treat this link as dangerous and do not open it.";
        });

        urlValue.setText(a.analyzedUrl());
        hostValue.setText(a.host().isEmpty() ? "—" : a.host());
        domainValue.setText(a.registrableDomain().isEmpty() ? "—" : a.registrableDomain());

        indicatorsBox.getChildren().clear();
        for (Indicator i : a.indicators()) {
            Label title = Ui.label(i.title(), "indicator-title");
            Label detail = Ui.label(i.detail(), "indicator-detail");
            HBox row = Ui.markerRow(Ui.dot(5, "sev-" + i.severity().name().toLowerCase(java.util.Locale.ROOT)),
                    title, detail);
            if (i.points() > 0) {
                Label points = new Label("+" + i.points());
                points.getStyleClass().add("indicator-points");
                points.setMinWidth(javafx.scene.layout.Region.USE_PREF_SIZE); // never squeeze the badge into "+…"
                row.getChildren().add(points);
            }
            indicatorsBox.getChildren().add(row);
        }
        Ui.setShown(copyStatus, false);
        Ui.setShown(resultPanel, true);
    }
}
