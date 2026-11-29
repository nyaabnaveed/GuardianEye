package com.guardianeye.controller;

import com.guardianeye.metadata.ByteFormat;
import com.guardianeye.metadata.CleanSummary;
import com.guardianeye.metadata.MalformedImageException;
import com.guardianeye.metadata.MetadataCategory;
import com.guardianeye.metadata.MetadataEntry;
import com.guardianeye.metadata.MetadataReport;
import com.guardianeye.metadata.MetadataService;
import com.guardianeye.metadata.UnsupportedImageException;
import com.guardianeye.ui.Background;
import com.guardianeye.ui.Dialogs;
import com.guardianeye.ui.Ui;
import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Locale;
import javafx.concurrent.Task;
import javafx.fxml.FXML;
import javafx.scene.control.Button;
import javafx.scene.control.CheckBox;
import javafx.scene.control.Label;
import javafx.scene.control.ProgressIndicator;
import javafx.scene.image.Image;
import javafx.scene.image.ImageView;
import javafx.scene.input.DragEvent;
import javafx.scene.input.Dragboard;
import javafx.scene.input.TransferMode;
import javafx.scene.layout.HBox;
import javafx.scene.layout.StackPane;
import javafx.scene.layout.VBox;
import javafx.stage.FileChooser;
import javafx.stage.Window;

/**
 * Controller for the Metadata Scrubber screen. Reading and cleaning run on a background thread;
 * results are applied on the JavaFX Application Thread.
 */
public final class MetadataController {

    private enum Tone { INFO, SUCCESS, WARNING, ERROR }

    private static final int MAX_ROWS = 150;

    @FXML private StackPane dropZone;
    @FXML private HBox fileInfoBox;
    @FXML private ImageView preview;
    @FXML private Label fileNameLabel;
    @FXML private Label fileDetailsLabel;
    @FXML private Label statusBanner;
    @FXML private VBox reportPanel;
    @FXML private Label gpsBanner;
    @FXML private Label reportSummary;
    @FXML private VBox metaList;
    @FXML private VBox containersBox;
    @FXML private VBox actionsPanel;
    @FXML private CheckBox keepOrientation;
    @FXML private Button cleanButton;
    @FXML private Button resetButton;
    @FXML private ProgressIndicator busy;
    @FXML private VBox resultPanel;
    @FXML private Label resultTitle;
    @FXML private VBox resultList;

    private final MetadataService service = new MetadataService();
    private Path currentFile;
    private MetadataReport currentReport;
    private Path lastDirectory;
    private int loadCounter;

    @FXML
    private void initialize() {
        Ui.setShown(fileInfoBox, false);
        Ui.setShown(statusBanner, false);
        Ui.setShown(reportPanel, false);
        Ui.setShown(actionsPanel, false);
        Ui.setShown(resultPanel, false);
        Ui.setShown(busy, false);
        Ui.setShown(gpsBanner, false);
    }

    // ------------------------------------------------------------------ choosing an image

    @FXML
    private void onBrowse() {
        FileChooser chooser = new FileChooser();
        chooser.setTitle("Choose an image");
        chooser.getExtensionFilters().addAll(
                new FileChooser.ExtensionFilter("Images (JPG, PNG)", "*.jpg", "*.jpeg", "*.png"),
                new FileChooser.ExtensionFilter("All files", "*.*"));
        if (lastDirectory != null && Files.isDirectory(lastDirectory)) {
            chooser.setInitialDirectory(lastDirectory.toFile());
        }
        File file = chooser.showOpenDialog(window());
        if (file != null) {
            load(file.toPath());
        }
    }

    @FXML
    private void onDragOver(DragEvent event) {
        Dragboard db = event.getDragboard();
        if (db.hasFiles() && !busy.isVisible()) {
            event.acceptTransferModes(TransferMode.COPY);
            if (!dropZone.getStyleClass().contains("drop-zone-active")) {
                dropZone.getStyleClass().add("drop-zone-active");
            }
        }
        event.consume();
    }

    @FXML
    private void onDragExited(DragEvent event) {
        dropZone.getStyleClass().remove("drop-zone-active");
    }

    @FXML
    private void onDrop(DragEvent event) {
        Dragboard db = event.getDragboard();
        boolean ok = db.hasFiles() && !db.getFiles().isEmpty();
        if (ok) {
            load(db.getFiles().get(0).toPath());
            if (db.getFiles().size() > 1) {
                setStatus("Only one image can be processed at a time, so the first file was used.", Tone.INFO);
            }
        }
        dropZone.getStyleClass().remove("drop-zone-active");
        event.setDropCompleted(ok);
        event.consume();
    }

    @FXML
    private void onReset() {
        loadCounter++; // ignore any scan still running
        currentFile = null;
        currentReport = null;
        preview.setImage(null);
        Ui.setShown(fileInfoBox, false);
        Ui.setShown(statusBanner, false);
        Ui.setShown(reportPanel, false);
        Ui.setShown(actionsPanel, false);
        Ui.setShown(resultPanel, false);
        Ui.setShown(busy, false);
    }

    // ------------------------------------------------------------------ inspecting

    private void load(Path file) {
        final int ticket = ++loadCounter;
        Ui.setShown(statusBanner, false);
        Ui.setShown(resultPanel, false);
        setBusy(true);

        Task<MetadataReport> task = new Task<>() {
            @Override
            protected MetadataReport call() throws Exception {
                return service.inspect(file);
            }
        };
        task.setOnSucceeded(e -> {
            if (ticket != loadCounter) {
                return;
            }
            setBusy(false);
            currentFile = file;
            currentReport = task.getValue();
            lastDirectory = file.toAbsolutePath().getParent();
            showReport(file, currentReport);
        });
        task.setOnFailed(e -> {
            if (ticket != loadCounter) {
                return;
            }
            setBusy(false);
            currentFile = null;
            currentReport = null;
            Ui.setShown(fileInfoBox, false);
            Ui.setShown(reportPanel, false);
            Ui.setShown(actionsPanel, false);
            setStatus(describe(task.getException(), "read"), Tone.ERROR);
        });
        Background.run(task);
    }

    private void showReport(Path file, MetadataReport r) {
        fileNameLabel.setText(r.fileName());
        String size = r.width() > 0 ? r.width() + " × " + r.height() + " px · " : "";
        fileDetailsLabel.setText(r.format().label() + " · " + size + ByteFormat.of(r.fileSize()));
        Image image = new Image(file.toUri().toString(), 260, 180, true, true, true);
        image.errorProperty().addListener((obs, was, isError) -> {
            if (isError) {
                preview.setImage(null);
            }
        });
        preview.setImage(image);
        Ui.setShown(fileInfoBox, true);

        metaList.getChildren().clear();
        containersBox.getChildren().clear();
        Ui.setShown(gpsBanner, r.hasGps());
        if (r.hasGps()) {
            gpsBanner.setText("This image contains GPS location data. Anyone you share the original with "
                    + "could see where it was taken.");
        }

        if (!r.hasMetadata()) {
            reportSummary.setText("No metadata was found in this image, so there is nothing to remove.");
            setStatus("This image is already clean.", Tone.SUCCESS);
        } else {
            long sensitive = r.entries().stream().filter(MetadataEntry::sensitive).count();
            reportSummary.setText(r.entries().size() + " readable field" + (r.entries().size() == 1 ? "" : "s")
                    + " found in " + r.containers().size() + " data block" + (r.containers().size() == 1 ? "" : "s")
                    + (sensitive > 0 ? ", " + sensitive + " of them potentially identifying (marked below)." : "."));
            Ui.setShown(statusBanner, false);
            fillEntries(r);
            fillContainers(r);
        }
        keepOrientation.setSelected(r.orientation() > 1);
        Ui.setShown(keepOrientation, r.hasMetadata() && r.orientation() > 0);
        cleanButton.setDisable(!r.hasMetadata());
        Ui.setShown(reportPanel, true);
        Ui.setShown(actionsPanel, true);
    }

    private void fillEntries(MetadataReport r) {
        int shown = 0;
        for (MetadataCategory cat : MetadataCategory.values()) {
            List<MetadataEntry> group = r.entries().stream().filter(e -> e.category() == cat).toList();
            if (group.isEmpty()) {
                continue;
            }
            metaList.getChildren().add(Ui.label(cat.title(), "meta-category"));
            for (MetadataEntry e : group) {
                if (shown++ >= MAX_ROWS) {
                    metaList.getChildren().add(Ui.label("… and more fields not shown.", "meta-more"));
                    return;
                }
                Label key = Ui.label(e.name(), "meta-key");
                key.setMinWidth(190);
                key.setMaxWidth(190);
                Label value = Ui.label(e.value(), "meta-value");
                HBox row = new HBox(14, key, value);
                HBox.setHgrow(value, javafx.scene.layout.Priority.ALWAYS);
                if (e.sensitive()) {
                    Label tag = new Label("identifying");
                    tag.getStyleClass().add("sensitive-tag");
                    tag.setMinWidth(javafx.scene.layout.Region.USE_PREF_SIZE);
                    row.getChildren().add(tag);
                }
                row.getStyleClass().add("meta-row");
                metaList.getChildren().add(row);
            }
        }
    }

    private void fillContainers(MetadataReport r) {
        if (r.containers().isEmpty()) {
            return;
        }
        containersBox.getChildren().add(Ui.label("Data blocks that will be removed", "meta-category"));
        for (String c : r.containers()) {
            containersBox.getChildren().add(Ui.markerRow(Ui.dot(3, "tip-dot"), Ui.label(c, "tip-text")));
        }
    }

    // ------------------------------------------------------------------ cleaning

    @FXML
    private void onClean() {
        if (currentFile == null || currentReport == null) {
            setStatus("Choose an image first.", Tone.ERROR);
            return;
        }
        final Path source = currentFile;
        final MetadataReport report = currentReport;

        FileChooser chooser = new FileChooser();
        chooser.setTitle("Save the cleaned copy as");
        chooser.setInitialFileName(MetadataService.suggestedName(source, report.format()));
        Path dir = source.toAbsolutePath().getParent();
        if (dir != null && Files.isDirectory(dir)) {
            chooser.setInitialDirectory(dir.toFile());
        }
        chooser.getExtensionFilters().add(report.format() == com.guardianeye.metadata.ImageFormat.JPEG
                ? new FileChooser.ExtensionFilter("JPEG image", "*.jpg", "*.jpeg")
                : new FileChooser.ExtensionFilter("PNG image", "*.png"));
        File chosen = chooser.showSaveDialog(window());
        if (chosen == null) {
            return; // user cancelled
        }
        Path target = withExtension(chosen.toPath(), report);

        if (isSameFile(source, target)) {
            boolean overwrite = Dialogs.confirm(window(), "Overwrite the original image?",
                    "You chose the original file as the destination. Saving will replace it with the cleaned "
                            + "version and the original metadata will be lost for good.\n\n"
                            + "Choose a different name to keep your original.",
                    "Overwrite original", "Cancel");
            if (!overwrite) {
                setStatus("Nothing was saved. Your original image is unchanged.", Tone.INFO);
                return;
            }
        }

        final boolean keep = keepOrientation.isVisible() && keepOrientation.isSelected();
        setBusy(true);
        Ui.setShown(statusBanner, false);
        Task<CleanSummary> task = new Task<>() {
            @Override
            protected CleanSummary call() throws Exception {
                return service.clean(source, target, keep);
            }
        };
        task.setOnSucceeded(e -> {
            setBusy(false);
            showSuccess(task.getValue());
        });
        task.setOnFailed(e -> {
            setBusy(false);
            setStatus(describe(task.getException(), "save"), Tone.ERROR);
        });
        Background.run(task);
    }

    private void showSuccess(CleanSummary s) {
        setStatus("Done. The cleaned image was saved to " + s.output() + ".", Tone.SUCCESS);
        resultTitle.setText("What was removed");
        resultList.getChildren().clear();
        for (String r : s.removed()) {
            resultList.getChildren().add(Ui.markerRow(Ui.label("✓", "check-icon", "check-pass"),
                    Ui.label(r, "check-text")));
        }
        resultList.getChildren().add(Ui.label("Size: " + ByteFormat.of(s.originalSize()) + " → "
                + ByteFormat.of(s.cleanedSize()) + ". The picture itself was copied unchanged (no re-compression), "
                + "so image quality is identical.", "check-detail"));
        resultList.getChildren().add(Ui.label("Verified: GuardianEye re-read the cleaned image and confirmed that "
                + (s.orientationKept() ? "only the orientation tag remains." : "no metadata remains."),
                "check-detail"));
        Ui.setShown(resultPanel, true);
    }

    // ------------------------------------------------------------------ helpers

    private void setBusy(boolean busyNow) {
        Ui.setShown(busy, busyNow);
        cleanButton.setDisable(busyNow || currentReport == null || !currentReport.hasMetadata());
        resetButton.setDisable(busyNow);
        dropZone.setDisable(busyNow);
    }

    private void setStatus(String message, Tone tone) {
        statusBanner.setText(message);
        for (Tone t : Tone.values()) {
            statusBanner.getStyleClass().remove("status-" + t.name().toLowerCase(Locale.ROOT));
        }
        statusBanner.getStyleClass().add("status-" + tone.name().toLowerCase(Locale.ROOT));
        Ui.setShown(statusBanner, true);
    }

    private Window window() {
        return dropZone.getScene() == null ? null : dropZone.getScene().getWindow();
    }

    /** Turns an exception into a short message a non-technical user can act on. */
    private static String describe(Throwable t, String action) {
        if (t instanceof UnsupportedImageException || t instanceof MalformedImageException) {
            return t.getMessage();
        }
        if (t instanceof IOException) {
            return "The image could not be " + (action.equals("read") ? "read" : "saved") + ": " + t.getMessage();
        }
        if (t instanceof IllegalStateException) {
            return t.getMessage();
        }
        return "Something unexpected went wrong while trying to " + action + " the image. Nothing was changed.";
    }

    /** Makes sure the saved file has an extension that matches the image format. */
    private static Path withExtension(Path chosen, MetadataReport report) {
        String name = chosen.getFileName().toString().toLowerCase(Locale.ROOT);
        boolean ok = report.format() == com.guardianeye.metadata.ImageFormat.JPEG
                ? name.endsWith(".jpg") || name.endsWith(".jpeg")
                : name.endsWith(".png");
        return ok ? chosen : chosen.resolveSibling(chosen.getFileName() + "." + report.format().extension());
    }

    private static boolean isSameFile(Path a, Path b) {
        try {
            return Files.exists(b) && Files.isSameFile(a, b);
        } catch (IOException e) {
            return a.toAbsolutePath().normalize().equals(b.toAbsolutePath().normalize());
        }
    }
}
