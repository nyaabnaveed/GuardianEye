package com.guardianeye.controller;

import com.guardianeye.ui.Dialogs;
import com.guardianeye.ui.Page;
import java.io.IOException;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import javafx.animation.Animation;
import javafx.animation.FadeTransition;
import javafx.animation.Interpolator;
import javafx.animation.KeyFrame;
import javafx.animation.KeyValue;
import javafx.animation.RotateTransition;
import javafx.animation.ScaleTransition;
import javafx.animation.Timeline;
import javafx.animation.TranslateTransition;
import javafx.fxml.FXML;
import javafx.fxml.FXMLLoader;
import javafx.scene.AccessibleRole;
import javafx.scene.Node;
import javafx.scene.Parent;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.ScrollPane;
import javafx.scene.input.KeyCode;
import javafx.scene.input.KeyEvent;
import javafx.scene.layout.Pane;
import javafx.scene.layout.Region;
import javafx.scene.layout.StackPane;
import javafx.scene.layout.VBox;
import javafx.scene.shape.Circle;
import javafx.stage.Stage;
import javafx.util.Duration;

/**
 * Controller of the application shell: top navigation, page switching, the home dashboard and the
 * hero illustration animations. Each tool screen has its own controller.
 */
public final class MainController {

    // shell
    @FXML private ScrollPane mainScroll;
    @FXML private StackPane contentRoot;
    @FXML private VBox homeContent;
    @FXML private VBox featureSection;

    // navigation
    @FXML private Label homeLink;
    @FXML private Label passwordLink;
    @FXML private Label metadataLink;
    @FXML private Label phishingLink;
    @FXML private Button getStartedButton;

    // home page actions
    @FXML private Button exploreButton;
    @FXML private Button learnMoreButton;
    @FXML private VBox cardPassword;
    @FXML private VBox cardMetadata;
    @FXML private VBox cardPhishing;
    @FXML private Button cardPasswordButton;
    @FXML private Button cardMetadataButton;
    @FXML private Button cardPhishingButton;

    // hero illustration
    @FXML private Pane orbitOuter;
    @FXML private Pane orbitMid;
    @FXML private Circle heroGlow;
    @FXML private Node chipPassword;
    @FXML private Node chipMetadata;
    @FXML private Node chipPhishing;

    private final Map<Page, Node> pages = new EnumMap<>(Page.class);
    private final Map<Page, Label> navLinks = new EnumMap<>(Page.class);
    private final List<Animation> heroAnimations = new ArrayList<>();
    private Page current = Page.HOME;
    private boolean windowMinimized;

    @FXML
    private void initialize() {
        pages.put(Page.HOME, homeContent);

        navLinks.put(Page.HOME, homeLink);
        navLinks.put(Page.PASSWORD, passwordLink);
        navLinks.put(Page.METADATA, metadataLink);
        navLinks.put(Page.PHISHING, phishingLink);
        navLinks.forEach(this::makeNavLink);

        getStartedButton.setOnAction(e -> navigate(Page.PASSWORD));
        exploreButton.setOnAction(e -> scrollToFeatures());
        learnMoreButton.setOnAction(e -> showAbout());

        link(cardPassword, cardPasswordButton, Page.PASSWORD);
        link(cardMetadata, cardMetadataButton, Page.METADATA);
        link(cardPhishing, cardPhishingButton, Page.PHISHING);

        // When the window is taller than the page, centre the page vertically; otherwise it scrolls.
        mainScroll.viewportBoundsProperty().addListener(
                (obs, old, bounds) -> contentRoot.setMinHeight(bounds.getHeight()));

        buildHeroAnimations();
        updateAnimations();
    }

    /** Called by {@link com.guardianeye.App} once the stage exists, so animations pause while minimized. */
    public void attachToStage(Stage stage) {
        stage.iconifiedProperty().addListener((obs, was, minimized) -> {
            windowMinimized = minimized;
            updateAnimations();
        });
    }

    // ------------------------------------------------------------------ navigation

    private void makeNavLink(Page page, Label label) {
        label.setCursor(javafx.scene.Cursor.HAND);
        label.setFocusTraversable(true);
        label.setAccessibleRole(AccessibleRole.HYPERLINK);
        label.setOnMouseClicked(e -> navigate(page));
        label.addEventHandler(KeyEvent.KEY_PRESSED, e -> {
            if (e.getCode() == KeyCode.ENTER || e.getCode() == KeyCode.SPACE) {
                navigate(page);
                e.consume();
            }
        });
    }

    /** Makes a whole feature card (and its button) open a page. */
    private void link(VBox card, Button button, Page page) {
        card.setOnMouseClicked(e -> navigate(page));
        button.setOnAction(e -> navigate(page));
    }

    /** Switches the visible screen. Does nothing when the page is already showing. */
    public void navigate(Page page) {
        if (page == current) {
            mainScroll.setVvalue(0);
            return;
        }
        Node view = pages.get(page);
        if (view == null) {
            try {
                view = load(page);
            } catch (IOException | RuntimeException e) {
                System.err.println("Could not open " + page + ": " + e);
                Dialogs.error(contentRoot.getScene().getWindow(), "Could not open this screen",
                        "GuardianEye was unable to load this screen. Please restart the application.");
                return;
            }
            pages.put(page, view);
        }
        current = page;
        contentRoot.getChildren().setAll(view);
        mainScroll.setVvalue(0);
        navLinks.forEach((p, label) -> {
            label.getStyleClass().remove("active-link");
            if (p == current) {
                label.getStyleClass().add("active-link");
            }
        });
        FadeTransition fade = new FadeTransition(Duration.millis(220), view);
        fade.setFromValue(0);
        fade.setToValue(1);
        fade.play();
        updateAnimations();
    }

    private Node load(Page page) throws IOException {
        return FXMLLoader.load(getClass().getResource(page.resource()));
    }

    // ------------------------------------------------------------------ home page actions

    private void scrollToFeatures() {
        if (current != Page.HOME) {
            navigate(Page.HOME);
        }
        contentRoot.applyCss();
        contentRoot.layout();
        double y = contentRoot.sceneToLocal(featureSection.localToScene(0, 0)).getY() - 24;
        double scrollable = contentRoot.getHeight() - mainScroll.getViewportBounds().getHeight();
        if (scrollable <= 0) {
            return; // everything is already visible
        }
        double target = Math.max(0, Math.min(1, y / scrollable));
        new Timeline(new KeyFrame(Duration.millis(450),
                new KeyValue(mainScroll.vvalueProperty(), target, Interpolator.EASE_BOTH))).play();
    }

    private void showAbout() {
        Dialogs.info(contentRoot.getScene().getWindow(), "About GuardianEye",
                "GuardianEye bundles three security tools that all run on your own computer:\n\n"
                        + "• Password Analyzer: your password is checked in memory and never saved, logged or sent anywhere.\n"
                        + "• Metadata Scrubber: images are read and cleaned locally. Your original file is only "
                        + "changed if you explicitly choose to overwrite it.\n"
                        + "• Phishing Link Checker: links are examined as text using built-in rules. They are never "
                        + "opened, loaded or downloaded.\n\n"
                        + "GuardianEye does not use online threat databases, so its results are guidance, not a guarantee.");
    }

    // ------------------------------------------------------------------ hero animations

    private void buildHeroAnimations() {
        rotate(orbitOuter, 90, 360);
        rotate(orbitMid, 60, -360);

        ScaleTransition pulse = new ScaleTransition(Duration.seconds(4.5), heroGlow);
        pulse.setFromX(0.90);
        pulse.setFromY(0.90);
        pulse.setToX(1.04);
        pulse.setToY(1.04);
        pulse.setAutoReverse(true);
        pulse.setCycleCount(Animation.INDEFINITE);
        pulse.setInterpolator(Interpolator.EASE_BOTH);
        heroAnimations.add(pulse);

        bob(chipPassword, 3.4, 0.0);
        bob(chipMetadata, 4.0, 0.9);
        bob(chipPhishing, 3.7, 1.8);
    }

    private void rotate(Node node, double seconds, double degrees) {
        RotateTransition spin = new RotateTransition(Duration.seconds(seconds), node);
        spin.setByAngle(degrees);
        spin.setInterpolator(Interpolator.LINEAR);
        spin.setCycleCount(Animation.INDEFINITE);
        heroAnimations.add(spin);
    }

    private void bob(Node node, double seconds, double delaySeconds) {
        TranslateTransition t = new TranslateTransition(Duration.seconds(seconds), node);
        t.setByY(-14);
        t.setDelay(Duration.seconds(delaySeconds));
        t.setAutoReverse(true);
        t.setCycleCount(Animation.INDEFINITE);
        t.setInterpolator(Interpolator.EASE_BOTH);
        heroAnimations.add(t);
    }

    /** The hero only animates while it is on screen and the window is not minimized (saves CPU). */
    private void updateAnimations() {
        boolean run = current == Page.HOME && !windowMinimized;
        for (Animation a : heroAnimations) {
            if (run) {
                a.play();
            } else {
                a.pause();
            }
        }
    }
}
