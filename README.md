# GuardianEye

A desktop cybersecurity toolkit built with **JavaFX, FXML, CSS and Maven**. GuardianEye puts three
privacy and security tools behind one polished dark-purple interface. Everything runs locally on your
computer; nothing is uploaded and no network connection is used.

## Features

| Screen | What it does |
|---|---|
| **Home** | Branding, hero section with an animated shield illustration, and cards that open each tool. |
| **Password Security** | Analyzes a password and rates it *Very Weak → Very Strong* with a score, a five-segment meter, a pass/fail checklist and concrete improvement tips. |
| **Metadata** | Reads the hidden data inside JPEG and PNG images (EXIF, GPS, camera, dates, software, XMP, IPTC, comments, embedded thumbnails) and saves a clean copy. |
| **Phishing Protection** | Scores a URL as *Low / Medium / High risk* with every contributing indicator explained. |

The top navigation, the *Get Started* / *Explore Features* / *Learn More* buttons and the three feature
cards are all wired up, and the active screen is highlighted in the navigation bar.

### Password Analyzer
* Checks length, uppercase, lowercase, digits, special characters, common passwords (with
  letter-for-digit swaps such as `p@ssw0rd`), keyboard runs (`qwerty`), sequences (`abc`, `1234`),
  repeated characters/blocks, dictionary words and years.
* Strength is derived from an estimated entropy in which guessable patterns are penalised, then
  capped by length so short passwords are never rated highly.
* Show/Hide toggle, Enter-to-analyze, Clear button, and clear messages for empty or invalid input.
* **Privacy:** the password is analyzed in memory only. It is never saved, logged, printed or sent
  anywhere, and the result object does not contain it. The bundled common-password list is used
  offline, so **no online breach lookup is performed** (and none is claimed).

### Metadata Scrubber
* Choose an image with the file dialog or drag and drop it onto the page. The format is detected from
  the file contents, not its name.
* Shows camera, date/time, GPS (decoded to coordinates), software and other fields, marks
  identifying ones, and lists every data block that will be removed.
* **Removal is real and lossless.** The cleaner rewrites the file without the metadata segments and
  copies the compressed picture data byte for byte, so image quality is unchanged. After writing,
  GuardianEye re-reads the cleaned image and refuses to save it if any metadata is still present.
* You choose where the cleaned copy is saved. The original is only replaced if you pick it as the
  destination *and* confirm a warning dialog (whose default button is *Cancel*).
* Optional: keep the EXIF *orientation* tag so photos taken in portrait mode are not displayed
  rotated.
* File reading and cleaning run on a background thread so the window never freezes.

### Phishing Link Checker
A transparent, rule-based engine (no hidden scoring). It looks at: IP address instead of a domain
(including disguised forms), `@` credentials tricks, URL shorteners, unusual length, many subdomains,
hyphen-stuffed domains, punycode and mixed-alphabet look-alikes, brand impersonation and typo-squatting
(`paypa1.com`), a trusted domain placed inside a subdomain, suspicious keywords, unusual ports and
protocols, risky file extensions, redirects hidden in the link, heavy percent-encoding and free
hosting platforms. A **Copy defanged link** button copies the URL as `hxxps://example[.]com`.

* **Safety:** the link is treated purely as text. GuardianEye never opens it, resolves the host,
  loads the page, downloads anything or launches a browser.
* A permanent notice explains that heuristic analysis cannot guarantee a site is safe or dangerous.
  No live threat-intelligence database is used.

## Technology

* Java (the project is configured for `release 26`, see `pom.xml`)
* JavaFX 26 (controls, FXML), JavaFX CSS (only JavaFX-supported properties are used)
* Maven, JUnit 5 (tests)
* No third-party runtime libraries: EXIF/XMP/IPTC/JPEG/PNG handling is implemented in plain Java.

## Project structure

```
guardianeye-fx-test/
├── pom.xml
└── src/
    ├── main/
    │   ├── java/com/guardianeye/
    │   │   ├── App.java                   application entry point (window sizing, scene)
    │   │   ├── controller/                MainController (shell, navigation, home, animations)
    │   │   │                              PasswordController, MetadataController, PhishingController
    │   │   ├── password/                  PasswordAnalyzer + result types
    │   │   ├── metadata/                  MetadataService, JpegProcessor, PngProcessor,
    │   │   │                              ExifParser, XmpReader, IptcReader, report types
    │   │   ├── phishing/                  UrlAnalyzer + result types
    │   │   └── ui/                        Page, Dialogs, MeterBar, SegmentedMeter, Background, Ui
    │   └── resources/com/guardianeye/
    │       ├── MainView.fxml              shell: navigation bar + home page
    │       ├── PasswordView.fxml  MetadataView.fxml  PhishingView.fxml
    │       ├── styles.css                 the single stylesheet for all screens and dialogs
    │       └── data/                      common-passwords.txt, common-words.txt
    └── test/java/com/guardianeye/         unit tests for the three engines
```

## Prerequisites

* A JDK that satisfies `maven.compiler.release` in `pom.xml` (currently **26**). To use an older JDK,
  lower that value and the `javafx.version` property together; the code itself uses only Java 17
  language features.
* Apache Maven 3.9+ with access to Maven Central (to download JavaFX).

## Run

```bash
mvn clean javafx:run      # build and launch the application
mvn test                  # run the unit tests
mvn clean package         # compile + test + package
```

Open the folder in VS Code or IntelliJ IDEA as a Maven project.

## Tests

`mvn test` runs the JUnit 5 suites in `src/test/java`:

* **PasswordAnalyzerTest**: common/weak/strong passwords, patterns, substitutions, validation, and
  that results never contain the password.
* **UrlAnalyzerTest**: about two dozen representative URLs per risk level, individual indicators,
  false-positive guards for real brand domains, invalid input and a "no network access" check.
* **MetadataServiceTest**: builds JPEG/PNG files that really contain EXIF, GPS, XMP, IPTC,
  comments and trailing data, then asserts they are read correctly, that cleaning removes every
  trace (including searching the raw bytes), that pixels are identical afterwards, that the original
  file is untouched, and that corrupted files are rejected without crashing.

## Known limitations

* **Image formats:** JPEG and PNG only. WebP, HEIC, TIFF, GIF and RAW files are rejected with a
  clear message rather than processed unsafely.
* **What "metadata" means:** the cleaner removes metadata *containers*. It cannot remove identifying
  information that is part of the picture itself (a visible watermark, a face, a street sign). The
  JFIF header, Adobe colour marker and ICC colour profile are kept because they are needed to display
  the image correctly.
* **Readable fields:** EXIF is fully parsed. For XMP and IPTC only the most common fields are
  displayed, although the whole block is removed. Maker-notes are reported as present, not decoded.
* **Phishing heuristics:** rules look at the address only. They can miss a brand-new phishing site
  with a clean-looking address and can flag a legitimate but unusual one. Results are guidance, not a
  verdict.
* **Password strength is an estimate.** The crack-time figure assumes a fast offline attack and is a
  rough illustration.
* **Styling:** JavaFX CSS has no transitions, so hover effects are instant state changes. The design
  uses the *Segoe UI* font, which is present on Windows; other systems fall back to the default font.
* Files over 100 MB are refused to keep memory use predictable.
